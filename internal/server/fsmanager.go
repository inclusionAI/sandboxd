// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"github.com/inclusionAI/sandboxd/internal/langrtmanager"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	imageapi "github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
)

type fsManager struct {
	rootfs *langrtmanager.LangRTManager
	s3     *s3MountManager
	oci    *ociMountManager

	mu              sync.Mutex
	sandboxRootfs   map[string]*langrtmanager.LanguageRuntime
	sandboxS3Mount  map[string][]*runtime.S3Config
	sandboxOCIMount map[string][]string
	sandboxState    map[string]sandboxFSState
	pendingCleanup  map[string][]string // image references already dropped, awaiting physical cleanup
	releaseLocks    keyedlock.Locks
	store           store.DbStore
	persistMu       sync.Mutex
}

type preparedFS struct {
	manager *fsManager
	rootfs  *langrtmanager.LanguageRuntime
	source  *runtime.RootfsConfig
	mounts  []*runtime.Mount
	s3      []*runtime.S3Config
	oci     []string
}

type sandboxFSState struct {
	Releasing bool                `json:"releasing,omitempty"`
	Rootfs    []byte              `json:"rootfs,omitempty"`
	S3        []*runtime.S3Config `json:"s3,omitempty"`
	OCI       []string            `json:"oci,omitempty"`
}

type storedSandboxFSStates struct {
	Items map[string]sandboxFSState `json:"items"`
}

func newFSManager(imgSvc imageapi.Service, stores ...store.DbStore) *fsManager {
	s3Mgr := newS3MountManagerForFS(imgSvc)
	ociMgr := newOciMountManagerForFS(imgSvc)
	var stateStore store.DbStore
	if len(stores) > 0 {
		stateStore = stores[0]
	}
	return &fsManager{
		rootfs:          langrtmanager.NewLanguageRuntimeManager(langrtmanager.NewDefaultMounter(imgSvc)),
		s3:              s3Mgr,
		oci:             ociMgr,
		sandboxRootfs:   make(map[string]*langrtmanager.LanguageRuntime),
		sandboxS3Mount:  make(map[string][]*runtime.S3Config),
		sandboxOCIMount: make(map[string][]string),
		sandboxState:    make(map[string]sandboxFSState),
		pendingCleanup:  make(map[string][]string),
		store:           stateStore,
	}
}

func newS3MountManagerForFS(imgSvc imageapi.Service) *s3MountManager {
	if imgSvc != nil {
		return newS3MountManager(imgSvc)
	}
	return &s3MountManager{
		entries:  make(map[string]*imageMountEntry),
		unmountF: func(_, _, _ string) error { return nil },
	}
}

func newOciMountManagerForFS(imgSvc imageapi.Service) *ociMountManager {
	if imgSvc != nil {
		return newOciMountManager(imgSvc)
	}
	return &ociMountManager{
		entries:  make(map[string]*imageMountEntry),
		unmountF: func(string) error { return nil },
	}
}

// Volumes and checkpoint requests must validate the same sibling as a new
// root, but must never initiate a conversion.
func (m *fsManager) imagePlan(ctx context.Context, image string, allowConversion bool) (imageapi.RootfsPlan, error) {
	if resolver, ok := m.oci.svc.(imageapi.RootfsResolver); ok && allowConversion {
		return resolver.ResolveRootfs(ctx, image)
	}
	if resolver, ok := m.oci.svc.(imageapi.ReadOnlyResolver); ok {
		return resolver.ResolveReadOnly(ctx, image)
	}
	return imageapi.RootfsPlan{ImageURL: image}, nil
}

// mountImage gives an optional Nydus mount part of the start budget and
// falls back once to the selected OCI digest while the caller is still live.
func mountImage[T any](ctx context.Context, plan imageapi.RootfsPlan, mount func(context.Context, string) (T, error)) (T, string, error) {
	ref := plan.ImageURL
	if plan.FallbackOCI != "" {
		attempt, cancel := imageapi.OptionalNydusContext(ctx)
		value, err := mount(attempt, ref)
		cancel()
		if err == nil {
			return value, ref, nil
		}
		if ctx.Err() != nil {
			var zero T
			return zero, "", ctx.Err()
		}
		logrus.WithError(err).Warnf("optional Nydus mount %s failed, retrying OCI %s", ref, plan.FallbackOCI)
		ref = plan.FallbackOCI
	}
	value, err := mount(ctx, ref)
	return value, ref, err
}

func (m *fsManager) prepareVolume(ctx context.Context, image string) (string, string, error) {
	plan, err := m.imagePlan(ctx, image, false)
	if err != nil {
		return "", "", err
	}
	return mountImage(ctx, plan, m.oci.mountOCIWithContext)
}

func (m *fsManager) prepareRootfs(ctx context.Context, request *runtime.StartRequest) (*langrtmanager.LanguageRuntime, error) {
	if request.GetRootfs().GetType() != runtime.RootfsSrcType_IMAGE {
		return m.rootfs.AddLangRuntimeWithContext(ctx, request, true)
	}
	image := request.Rootfs.GetImageUrl()
	plan, err := m.imagePlan(ctx, image, request.CheckpointInfo == nil)
	if err != nil {
		return nil, err
	}
	// Pin the physical image in the runtime without changing the caller's tag.
	resolved := request
	if plan.ImageURL != image || plan.FallbackOCI != "" {
		resolved = proto.Clone(request).(*runtime.StartRequest)
	}
	root, _, err := mountImage(ctx, plan, func(ctx context.Context, ref string) (*langrtmanager.LanguageRuntime, error) {
		if resolved != request {
			resolved.Rootfs.Source = &runtime.RootfsConfig_ImageUrl{ImageUrl: ref}
		}
		return m.rootfs.AddLangRuntimeWithContext(ctx, resolved, true)
	})
	return root, err
}

func (m *fsManager) Prepare(ctx context.Context, request *runtime.StartRequest) (_ *preparedFS, retErr error) {
	rootfs, err := m.prepareRootfs(ctx, request)
	if err != nil {
		stage := "rootfs preparation"
		if request.Rootfs != nil && request.Rootfs.Type == runtime.RootfsSrcType_IMAGE {
			stage = "image pull (rootfs)"
		}
		return nil, errord.WithStage(stage, err)
	}
	rootfs.IncRef()

	prepared := &preparedFS{
		manager: m,
		rootfs:  rootfs,
		source:  proto.Clone(request.Rootfs).(*runtime.RootfsConfig),
	}
	if prepared.source.Type == runtime.RootfsSrcType_IMAGE {
		// Reopen the exact mount after restart, even if the sibling has
		// been published or the original tag has changed in the meantime.
		prepared.source.Source = &runtime.RootfsConfig_ImageUrl{ImageUrl: rootfs.RootFS.Config().ImageUrl}
	}
	defer func() {
		if retErr != nil {
			prepared.Rollback()
		}
	}()

	// One start observes a single version for repeated logical references.
	selected := make(map[string]string)
	if prepared.source.Type == runtime.RootfsSrcType_IMAGE {
		selected[request.Rootfs.GetImageUrl()] = prepared.source.GetImageUrl()
	}
	prepared.mounts = cloneMounts(request.Mounts)
	for _, mount := range prepared.mounts {
		if mount == nil {
			continue
		}
		switch src := mount.GetSource().(type) {
		case *runtime.Mount_HostPath:
		case *runtime.Mount_S3Config:
			if err := requireReadOnlyMount(mount); err != nil {
				return nil, fmt.Errorf("invalid S3 mount: %w", err)
			}
			path, err := m.s3.mountS3(src.S3Config)
			if err != nil {
				return nil, fmt.Errorf("failed to mount S3: %w", err)
			}
			mount.Source = &runtime.Mount_HostPath{HostPath: path}
			prepared.s3 = append(prepared.s3, src.S3Config)
		case *runtime.Mount_ImageUrl:
			if err := requireReadOnlyMount(mount); err != nil {
				return nil, fmt.Errorf("invalid image mount: %w", err)
			}
			ref, seen := selected[src.ImageUrl]
			var path string
			if seen {
				path, err = m.oci.mountOCIWithContext(ctx, ref)
			} else {
				path, ref, err = m.prepareVolume(ctx, src.ImageUrl)
			}
			if err != nil {
				return nil, errord.WithStage("image pull (volume "+mount.Target+")", err)
			}
			mount.Source = &runtime.Mount_HostPath{HostPath: path}
			selected[src.ImageUrl] = ref
			prepared.oci = append(prepared.oci, ref)
		default:
			if mount.GetHostPath() == "" {
				logrus.Warnf("mount %s has no source, skipping", mount.GetTarget())
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return prepared, nil
}

func (m *fsManager) Commit(sandboxID string, prepared *preparedFS) error {
	if sandboxID == "" || prepared == nil {
		return fmt.Errorf("sandbox filesystem commit requires an ID and prepared state")
	}
	state, err := stateFromPrepared(prepared)
	if err != nil {
		return fmt.Errorf("encode filesystem state for sandbox %s: %w", sandboxID, err)
	}

	unlock, _ := m.releaseLocks.Acquire(context.Background(), sandboxID)
	defer unlock()
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.mu.Lock()
	if _, exists := m.sandboxState[sandboxID]; exists {
		m.mu.Unlock()
		return fmt.Errorf("filesystem state for sandbox %s already exists", sandboxID)
	}
	m.sandboxRootfs[sandboxID] = prepared.rootfs
	if len(prepared.s3) > 0 {
		m.sandboxS3Mount[sandboxID] = append([]*runtime.S3Config(nil), prepared.s3...)
	}
	if len(prepared.oci) > 0 {
		m.sandboxOCIMount[sandboxID] = append([]string(nil), prepared.oci...)
	}
	m.sandboxState[sandboxID] = state
	m.mu.Unlock()
	if err := m.persistCurrentState(); err != nil {
		m.mu.Lock()
		delete(m.sandboxRootfs, sandboxID)
		delete(m.sandboxS3Mount, sandboxID)
		delete(m.sandboxOCIMount, sandboxID)
		delete(m.sandboxState, sandboxID)
		m.mu.Unlock()
		return fmt.Errorf("persist filesystem state for sandbox %s: %w", sandboxID, err)
	}
	return nil
}

func (m *fsManager) Release(sandboxID string) error {
	return m.release(sandboxID, true)
}

func (m *fsManager) Shutdown() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.sandboxState))
	for id := range m.sandboxState {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		if err := m.Release(id); err != nil {
			logrus.WithError(err).Warnf("retaining incomplete filesystem cleanup for %s", id)
		}
	}
	m.s3.cleanupAllS3Unmounts()
	m.oci.cleanupAllOciUnmounts()
}

func stateFromPrepared(prepared *preparedFS) (sandboxFSState, error) {
	if prepared == nil || prepared.source == nil {
		return sandboxFSState{}, fmt.Errorf("rootfs source is missing")
	}
	rootfs, err := proto.Marshal(prepared.source)
	if err != nil {
		return sandboxFSState{}, fmt.Errorf("marshal rootfs source: %w", err)
	}
	return sandboxFSState{
		Rootfs: rootfs,
		S3:     cloneS3Configs(prepared.s3),
		OCI:    append([]string(nil), prepared.oci...),
	}, nil
}

func cloneS3Configs(configs []*runtime.S3Config) []*runtime.S3Config {
	cloned := make([]*runtime.S3Config, 0, len(configs))
	for _, cfg := range configs {
		if cfg == nil {
			cloned = append(cloned, nil)
			continue
		}
		cloned = append(cloned, proto.Clone(cfg).(*runtime.S3Config))
	}
	return cloned
}

func cloneFSState(state sandboxFSState) sandboxFSState {
	return sandboxFSState{
		Releasing: state.Releasing,
		Rootfs:    append([]byte(nil), state.Rootfs...),
		S3:        cloneS3Configs(state.S3),
		OCI:       append([]string(nil), state.OCI...),
	}
}

func (m *fsManager) persistState() error {
	if m.store == nil {
		return nil
	}
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	return m.persistCurrentState()
}

func (m *fsManager) persistCurrentState() error {
	if m.store == nil {
		return nil
	}
	m.mu.Lock()
	items := make(map[string]sandboxFSState, len(m.sandboxState))
	for sandboxID, state := range m.sandboxState {
		items[sandboxID] = cloneFSState(state)
	}
	m.mu.Unlock()

	data, err := json.Marshal(storedSandboxFSStates{Items: items})
	if err != nil {
		return fmt.Errorf("encode sandbox filesystem state: %w", err)
	}
	if err := m.store.StoreRaw(config.SandboxFSStateBucket, data); err != nil {
		return fmt.Errorf("store sandbox filesystem state: %w", err)
	}
	return nil
}

// Restore is the recovery path for callers without managed collections.
func (m *fsManager) Restore(sandboxExists func(string) bool) error {
	return m.restoreWithManaged(sandboxExists, nil)
}

// Reestablish all ordinary and managed owners before releasing even one
// orphan. The callback must also run on nodes without ordinary sandbox state.
func (m *fsManager) restoreWithManaged(sandboxExists func(string) bool, recoverManaged func() error) error {
	var stored storedSandboxFSStates
	if m.store != nil {
		data, err := m.store.LoadRaw(config.SandboxFSStateBucket)
		if err != nil {
			if !errord.IsNotFound(err) {
				return fmt.Errorf("load sandbox filesystem state: %w", err)
			}
		} else if err := json.Unmarshal(data, &stored); err != nil {
			return fmt.Errorf("decode sandbox filesystem state: %w", err)
		}
	}
	ids := make([]string, 0, len(stored.Items))
	orphaned := make(map[string]bool, len(stored.Items))
	for sandboxID := range stored.Items {
		ids = append(ids, sandboxID)
		orphaned[sandboxID] = stored.Items[sandboxID].Releasing || (sandboxExists != nil && !sandboxExists(sandboxID))
	}
	// Restore live sandboxes first so shared mount references exist before
	// orphan state is reacquired and released. Otherwise an orphan sorted first
	// could unmount a daemon that a recovered sandbox still uses.
	sort.Slice(ids, func(i, j int) bool {
		if orphaned[ids[i]] != orphaned[ids[j]] {
			return !orphaned[ids[i]]
		}
		return ids[i] < ids[j]
	})

	// Acquire all live references before considering any orphan release.
	// Two orphans can also share a legacy mount record. Releasing the first
	// one too early would remove the second one's only recovery identity.
	for _, sandboxID := range ids {
		state := cloneFSState(stored.Items[sandboxID])
		state.Releasing = orphaned[sandboxID]
		if err := m.restoreSandbox(sandboxID, state, orphaned[sandboxID]); err != nil {
			return fmt.Errorf("sandbox %s: %w", sandboxID, err)
		}
	}
	if recoverManaged != nil {
		if err := recoverManaged(); err != nil {
			return fmt.Errorf("recover managed image leases: %w", err)
		}
	}
	for _, sandboxID := range ids {
		if orphaned[sandboxID] {
			if err := m.release(sandboxID, false); err != nil {
				// All live owners are registered. A busy unowned overlay is
				// cleanup work, not a reason to repeatedly abort startup.
				logrus.WithError(err).WithField("sandbox_id", sandboxID).Warn("orphan filesystem cleanup deferred")
			}
		}
	}
	if len(stored.Items) == 0 {
		return nil
	}
	return m.persistState()
}

// These are existing, possibly live filesystems, not speculative acquisitions
// for a new start. A later recovery failure must not roll back a running
// sandbox's mounts. Abort startup before orphan reconciliation instead.
func (m *fsManager) restoreSandbox(sandboxID string, state sandboxFSState, orphan bool) error {
	rootfs := &runtime.RootfsConfig{}
	if len(state.Rootfs) == 0 {
		return fmt.Errorf("rootfs source is missing")
	}
	if err := proto.Unmarshal(state.Rootfs, rootfs); err != nil {
		return fmt.Errorf("unmarshal rootfs source: %w", err)
	}
	prepared := &preparedFS{manager: m, source: rootfs}
	ctx := context.Background()
	var err error
	recoverRef := imageapi.RecoveryReference
	if orphan {
		// Never create an OSS daemon or pull an orphan image. Unclaimed
		// distill-fs daemons are reconciled after all live owners are known.
		recoverRef = imageapi.OrphanRecoveryReference
	}
	if rootfs.Type == runtime.RootfsSrcType_IMAGE {
		var ref string
		ctx, ref, err = recoverRef(ctx, m.oci.svc, rootfs.GetImageUrl())
		if err == nil {
			rootfs.Source = &runtime.RootfsConfig_ImageUrl{ImageUrl: ref}
		}
	}
	if err == nil && (!orphan || rootfs.Type == runtime.RootfsSrcType_IMAGE) {
		prepared.rootfs, err = m.rootfs.AddLangRuntimeWithContext(ctx, &runtime.StartRequest{SandboxID: sandboxID, Rootfs: rootfs}, true)
	}
	if err != nil && (!orphan || !errors.Is(err, os.ErrNotExist)) {
		return fmt.Errorf("restore rootfs: %w", err)
	}
	if prepared.rootfs != nil {
		prepared.rootfs.IncRef()
	}
	if !orphan {
		for _, cfg := range state.S3 {
			if _, err := m.s3.mountS3(cfg); err != nil {
				return fmt.Errorf("restore S3 mount: %w", err)
			}
			prepared.s3 = append(prepared.s3, cfg)
		}
	}
	for _, imageURL := range state.OCI {
		volumeCtx, ref, err := recoverRef(context.Background(), m.oci.svc, imageURL)
		if err == nil {
			_, err = m.oci.mountOCIWithContext(volumeCtx, ref)
		}
		if err != nil {
			if orphan && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("restore OCI mount: %w", err)
		}
		prepared.oci = append(prepared.oci, ref)
	}

	if !orphan {
		// Persist the physical root and volume keys before accepting starts.
		// A later OCI start can legitimately reuse a recovered legacy tag.
		state, err = stateFromPrepared(prepared)
		if err != nil {
			return fmt.Errorf("encode recovered filesystem state: %w", err)
		}
	}
	m.mu.Lock()
	m.sandboxRootfs[sandboxID] = prepared.rootfs
	m.sandboxS3Mount[sandboxID] = cloneS3Configs(prepared.s3)
	m.sandboxOCIMount[sandboxID] = append([]string(nil), prepared.oci...)
	m.sandboxState[sandboxID] = cloneFSState(state)
	m.mu.Unlock()
	return nil
}

// Record intent before dropping any references. After detach, a failed
// write restores only the ledger entry so the retry cannot decrement a new owner.
func (m *fsManager) updateRelease(id string, complete, persist bool) error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.mu.Lock()
	previous, exists := m.sandboxState[id]
	if complete {
		delete(m.sandboxState, id)
		delete(m.pendingCleanup, id)
	} else if exists && !previous.Releasing {
		next := previous
		next.Releasing = true
		m.sandboxState[id] = next
	} else {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	if !persist || !exists {
		return nil
	}
	if err := m.persistCurrentState(); err != nil {
		m.mu.Lock()
		m.sandboxState[id] = previous
		m.mu.Unlock()
		return fmt.Errorf("persist filesystem release for sandbox %s (complete=%t): %w", id, complete, err)
	}
	return nil
}

func (m *fsManager) release(sandboxID string, persist bool) error {
	if sandboxID == "" {
		return nil
	}
	unlock, _ := m.releaseLocks.Acquire(context.Background(), sandboxID)
	defer unlock()
	return m.releaseLocked(sandboxID, persist, func(image string) error {
		return m.oci.releaseOCI(context.Background(), image, retryDetach)
	})
}

// retryReleases only processes recorded cleanup work. The same ID may have
// been reused after the snapshot, so recheck intent under its lifecycle lock.
func (m *fsManager) retryReleases(ctx context.Context) {
	// Several failed owners can name one image. Retry its pending detach
	// once per sweep, preserving the error for every affected ledger.
	unowned := m.oci.unownedImages()
	results := make(map[string]error)
	retry := func(image string) error {
		delete(unowned, image)
		if err, tried := results[image]; tried {
			return err
		}
		results[image] = m.oci.releaseOCI(ctx, image, retryDetach)
		return results[image]
	}
	m.mu.Lock()
	var ids []string
	for id, state := range m.sandboxState {
		if state.Releasing {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	for _, id := range ids {
		unlock, err := m.releaseLocks.Acquire(ctx, id)
		if err != nil {
			return
		}
		m.mu.Lock()
		releasing := m.sandboxState[id].Releasing
		m.mu.Unlock()
		if releasing {
			if err := m.releaseLocked(id, true, retry); err != nil {
				logrus.WithError(err).WithField("sandbox_id", id).Warn("filesystem cleanup deferred")
			}
		}
		unlock()
	}
	// Canceled prepares and failed commits have no durable sandbox ID.
	// The lower service retains their unowned mounts until cleanup succeeds.
	for image := range unowned {
		if ctx.Err() != nil {
			return
		}
		if err := m.oci.releaseOCI(ctx, image, retryDetach); err != nil {
			logrus.WithError(err).WithField("image", image).Warn("unowned image cleanup deferred")
		}
	}
}

func (m *fsManager) releaseLocked(sandboxID string, persist bool, retry func(string) error) error {
	if persist {
		if err := m.updateRelease(sandboxID, false, true); err != nil {
			return err
		}
	}

	m.mu.Lock()
	pending := m.pendingCleanup[sandboxID]
	rootfs := m.sandboxRootfs[sandboxID]
	s3Configs := m.sandboxS3Mount[sandboxID]
	ociURLs := m.sandboxOCIMount[sandboxID]
	delete(m.sandboxRootfs, sandboxID)
	delete(m.sandboxS3Mount, sandboxID)
	delete(m.sandboxOCIMount, sandboxID)
	m.mu.Unlock()

	var failed []string
	var failures []error
	record := func(image string, err error) {
		if err != nil && image != "" {
			failed = append(failed, image)
			failures = append(failures, fmt.Errorf("release image %s: %w", image, err))
		}
	}
	// A failed detach already dropped its reference. A retry must never
	// decrement an image now owned by a different sandbox.
	for _, image := range pending {
		record(image, retry(image))
	}
	if rootfs != nil {
		record(rootfs.RootFS.Config().ImageUrl, rootfs.DecRef())
	}
	for _, cfg := range s3Configs {
		if err := m.s3.unmountS3(cfg); err != nil {
			logrus.Warnf("failed to unmount S3 for sandbox %s: %v", sandboxID, err)
		}
	}
	for _, image := range ociURLs {
		record(image, m.oci.unmountOCI(image))
	}
	if len(failures) > 0 {
		m.mu.Lock()
		m.pendingCleanup[sandboxID] = failed
		m.mu.Unlock()
		return errors.Join(failures...)
	}
	return m.updateRelease(sandboxID, true, persist)
}

func (p *preparedFS) RootfsPath() string {
	if p == nil || p.rootfs == nil || p.rootfs.RootFS == nil {
		return ""
	}
	return p.rootfs.RootFS.Path()
}

func (p *preparedFS) Mounts() []*runtime.Mount {
	if p == nil {
		return nil
	}
	return p.mounts
}

func (p *preparedFS) Rollback() {
	if p == nil {
		return
	}
	if p.rootfs != nil {
		p.rootfs.DecRef()
		p.rootfs = nil
	}
	for _, cfg := range p.s3 {
		_ = p.manager.s3.unmountS3(cfg)
	}
	for _, url := range p.oci {
		_ = p.manager.oci.unmountOCI(url)
	}
	p.s3 = nil
	p.oci = nil
}

func cloneMounts(mounts []*runtime.Mount) []*runtime.Mount {
	cloned := make([]*runtime.Mount, 0, len(mounts))
	for _, mount := range mounts {
		if mount == nil {
			cloned = append(cloned, nil)
			continue
		}
		cloned = append(cloned, proto.Clone(mount).(*runtime.Mount))
	}
	return cloned
}
