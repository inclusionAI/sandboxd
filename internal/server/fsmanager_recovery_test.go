// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	imageapi "github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/oci"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRestoreClaimsManagedImagesBeforeDroppingOrphans(t *testing.T) {
	for _, fail := range []bool{false, true} {
		state := store.NewMockStore()
		before := newFSManager(newFSTestImageService(), state)
		commitRequest(t, before, rootRequest("orphan", sourceRef))
		b := newFSTestImageService()
		shared := imageapi.NewSharedOCIService(b)
		after := newFSManager(shared, state)
		err := after.restoreWithManaged(func(string) bool { return false }, func() error {
			require.Equal(t, 1, b.mountCalls(sourceRef))
			require.Zero(t, b.umountCalls(sourceRef))
			_, err := shared.MountOCI(t.Context(), &imageapi.OCIMountRequest{ImageURL: sourceRef})
			require.NoError(t, err)
			if fail {
				return errors.New("binding mismatch")
			}
			return nil
		})
		require.Zero(t, b.umountCalls(sourceRef))
		require.Equal(t, 1, b.mountCalls(sourceRef))
		if fail {
			require.ErrorContains(t, err, "binding mismatch")
			require.Contains(t, readFSState(t, state).Items, "orphan")
			continue
		}
		require.NoError(t, err)
		require.Empty(t, readFSState(t, state).Items)
		require.NoError(t, shared.UmountOCI(&imageapi.OCIUmountRequest{ImageURL: sourceRef}))
		require.Equal(t, 1, b.umountCalls(sourceRef))
	}
}

func TestRestoreManagedWithoutOrdinarySandboxRecords(t *testing.T) {
	after := newFSManager(newFSTestImageService(), store.NewMockStore())
	err := after.restoreWithManaged(nil, func() error { return errors.New("called") })
	require.ErrorContains(t, err, "called")
}

func TestRestoreMissingDigestOrphanDoesNotFetch(t *testing.T) {
	var requests atomic.Int32
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.NotFound(w, r)
	}))
	defer reg.Close()
	ref := strings.Replace(sourceRef, "registry.example", strings.TrimPrefix(reg.URL, "http://"), 1)
	state := store.NewMockStore()
	req := rootRequest("deleted", ref)
	req.Mounts = []*runtime.Mount{{Target: "/data", Options: []string{"ro"}, Source: &runtime.Mount_ImageUrl{ImageUrl: ref}}}
	commitRequest(t, newFSManager(newFSTestImageService(), state), req)
	dir := t.TempDir()
	manager, err := oci.NewManager(dir, "")
	require.NoError(t, err)
	defer manager.Close()
	w, err := imageapi.NewHttpWorker(&imageapi.HttpWorkerConfig{OCIManager: manager, DBPath: filepath.Join(dir, "mounts.db")})
	require.NoError(t, err)
	defer w.Close()
	after := newFSManager(imageapi.NewSharedOCIService(w), state)
	require.Error(t, after.Restore(func(string) bool { return true }), "a missing live digest must not be ignored")
	require.NoError(t, after.Restore(func(string) bool { return false }))
	require.Zero(t, requests.Load())
	require.Empty(t, readFSState(t, state).Items)
}

func readFSState(t *testing.T, db store.DbStore) storedSandboxFSStates {
	t.Helper()
	raw, err := db.LoadRaw(config.SandboxFSStateBucket)
	require.NoError(t, err)
	var result storedSandboxFSStates
	require.NoError(t, json.Unmarshal(raw, &result))
	return result
}

func TestRootDetachFailureRetainsCleanupAndProtectsReplacement(t *testing.T) {
	state := store.NewMockStore()
	b := &ownershipBackend{}
	f := newFSManager(imageapi.NewSharedOCIService(b), state)
	commitRequest(t, f, rootRequest("old", sourceRef))
	b.failRelease.Store(true)
	require.ErrorContains(t, f.Release("old"), "busy")
	require.True(t, readFSState(t, state).Items["old"].Releasing)
	require.ErrorContains(t, f.Release("old"), "busy")
	require.EqualValues(t, 2, b.unmounts.Load())
	b.failRelease.Store(false)
	commitRequest(t, f, rootRequest("new", sourceRef))
	require.EqualValues(t, 3, b.unmounts.Load())
	require.NoError(t, f.Release("old"))
	require.EqualValues(t, 3, b.unmounts.Load(), "a retry must not release a replacement")
	require.NoError(t, f.Release("new"))
	require.EqualValues(t, 4, b.unmounts.Load())
	require.Empty(t, readFSState(t, state).Items)
}

func TestRestartRetriesUnfinishedDetachEvenWithSandboxMetadata(t *testing.T) {
	state := store.NewMockStore()
	b := &ownershipBackend{}
	f := newFSManager(imageapi.NewSharedOCIService(b), state)
	commitRequest(t, f, rootRequest("old", sourceRef))
	b.failRelease.Store(true)
	require.ErrorContains(t, f.Release("old"), "busy")
	restart := newFSManager(imageapi.NewSharedOCIService(b), state)
	require.NoError(t, restart.Restore(func(string) bool { return true }))
	require.True(t, readFSState(t, state).Items["old"].Releasing)
	require.EqualValues(t, 2, b.unmounts.Load())
	b.failRelease.Store(false)
	restart.retryReleases(t.Context())
	require.EqualValues(t, 3, b.unmounts.Load())
	require.Empty(t, readFSState(t, state).Items)
	require.NoError(t, restart.Release("old"))
	require.EqualValues(t, 3, b.unmounts.Load())
}

type failFSWriteStore struct {
	store.DbStore
	writes int
	failAt int
}

func (s *failFSWriteStore) StoreRaw(key string, data []byte) error {
	s.writes++
	if s.writes == s.failAt {
		return errors.New("disk full")
	}
	return s.DbStore.StoreRaw(key, data)
}

func TestReleaseRetriesIntentAndFinalLedgerFailures(t *testing.T) {
	for _, failAt := range []int{2, 3} {
		state := &failFSWriteStore{DbStore: store.NewMockStore(), failAt: failAt}
		b := &ownershipBackend{}
		f := newFSManager(imageapi.NewSharedOCIService(b), state)
		commitRequest(t, f, rootRequest("s", sourceRef))
		require.ErrorContains(t, f.Release("s"), "disk full")
		item := readFSState(t, state).Items["s"]
		require.Equal(t, failAt == 3, item.Releasing)
		require.EqualValues(t, failAt-2, b.unmounts.Load())
		require.NoError(t, f.Release("s"))
		require.Empty(t, readFSState(t, state).Items)
		require.EqualValues(t, 1, b.unmounts.Load())
	}
}

type remappedFSBackend struct {
	*fsTestImageService
	aliases map[string]string
}

func (b *remappedFSBackend) RecoverImage(ctx context.Context, image string) (context.Context, string, error) {
	if ref := b.aliases[image]; ref != "" {
		return ctx, ref, nil
	}
	return ctx, image, nil
}

func TestRestorePersistsPhysicalRootAndVolumeAcrossTwoRestarts(t *testing.T) {
	state := store.NewMockStore()
	const root = "registry.example/rootfs:latest"
	const volume = "registry.example/data:latest"
	const physicalRoot = root + "_nydus_v3"
	const physicalVolume = "registry.example/data@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	before := newFSManager(newFSTestImageService(), state)
	prepareAndCommitFS(t, before, "live")
	b := &remappedFSBackend{fsTestImageService: newFSTestImageService(), aliases: map[string]string{root: physicalRoot, volume: physicalVolume}}
	first := newFSManager(imageapi.NewSharedOCIService(b), state)
	require.NoError(t, first.Restore(func(string) bool { return true }))
	saved := readFSState(t, state).Items["live"]
	var recovered runtime.RootfsConfig
	require.NoError(t, proto.Unmarshal(saved.Rootfs, &recovered))
	require.Equal(t, physicalRoot, recovered.GetImageUrl())
	require.Equal(t, []string{physicalVolume}, saved.OCI)
	// A new owner now uses OCI under the same original tags.
	prepareAndCommitFS(t, first, "new")
	secondBackend := newFSTestImageService()
	second := newFSManager(imageapi.NewSharedOCIService(secondBackend), state)
	require.NoError(t, second.Restore(func(string) bool { return true }))
	require.NoError(t, second.Release("new"))
	for _, ref := range []string{physicalRoot, physicalVolume} {
		require.Equal(t, 1, secondBackend.mountCalls(ref))
		require.Zero(t, secondBackend.umountCalls(ref))
	}
	require.NoError(t, second.Release("live"))
	for _, ref := range []string{root, volume, physicalRoot, physicalVolume} {
		require.Equal(t, 1, secondBackend.umountCalls(ref))
	}
}

type retryLockBackend struct {
	*ownershipBackend
}

func (*retryLockBackend) CleanupUnowned(ctx context.Context, _ string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * time.Second):
		return errors.New("retry lost its context")
	}
}

func TestDeferredImageCleanupHonorsLockDeadline(t *testing.T) {
	for _, volume := range []bool{false, true} {
		b := &retryLockBackend{ownershipBackend: &ownershipBackend{}}
		f := newFSManager(b, store.NewMockStore())
		req := rootRequest("old", sourceRef)
		if volume {
			req = volumeRequest(t, "old")
		}
		commitRequest(t, f, req)
		b.failRelease.Store(true)
		require.ErrorContains(t, f.Release("old"), "busy")
		unlock := func() {}
		if volume {
			var err error
			unlock, err = f.oci.operations.Acquire(t.Context(), logicalImage)
			require.NoError(t, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		done := make(chan struct{})
		go func() { defer close(done); f.retryReleases(ctx) }()
		select {
		case <-done:
			unlock()
		case <-time.After(time.Second):
			unlock()
			cancel()
			t.Fatal("cleanup ignored the image lock deadline")
		}
		err := ctx.Err()
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.True(t, f.sandboxState["old"].Releasing)
		require.Contains(t, f.pendingCleanup, "old")
	}
}

func TestRollbackCleanupDoesNotNeedAnotherAcquire(t *testing.T) {
	b := &ownershipBackend{}
	f := newFSManager(imageapi.NewSharedOCIService(b), store.NewMockStore())
	p, err := f.Prepare(t.Context(), fsTestStartRequest("uncommitted"))
	require.NoError(t, err)
	b.failRelease.Store(true)
	p.Rollback()
	require.Empty(t, f.sandboxState)
	require.EqualValues(t, 2, b.unmounts.Load())
	b.failRelease.Store(false)
	f.retryReleases(t.Context())
	require.EqualValues(t, 4, b.unmounts.Load())
	require.Empty(t, f.oci.entries)
	f.retryReleases(t.Context())
	require.EqualValues(t, 4, b.unmounts.Load())
}
