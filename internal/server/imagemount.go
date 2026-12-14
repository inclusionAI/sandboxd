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
	"errors"
	"fmt"
	"strings"
	"sync"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	imgApi "github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/sirupsen/logrus"

	"github.com/inclusionAI/sandboxd/internal/keyedlock"
)

// imageMountEntry tracks a shared image mount with reference counting.
// Multiple sandboxes using the same image share one mount point.
type imageMountEntry struct {
	refcount int
	path     string // local mount path
}

// requireReadOnlyMount enforces that S3/OCI-image mounts carry the "ro" option.
// The underlying FUSE source is read-only, so without an explicit "ro" the OCI
// spec would describe the mount as writable while writes silently fail at the
// FUSE layer.
func requireReadOnlyMount(m *runtime.Mount) error {
	if !hasReadOnlyOption(m.GetOptions()) {
		return fmt.Errorf("mount target %q must include the \"ro\" option: S3/image mounts are read-only", m.GetTarget())
	}
	return nil
}

// hasReadOnlyOption reports whether opts contains the "ro" mount option.
func hasReadOnlyOption(opts []string) bool {
	for _, opt := range opts {
		if opt == "ro" {
			return true
		}
	}
	return false
}

// s3UnmountFunc is the function type for unmounting S3 mounts.
type s3UnmountFunc func(endpoint, bucket, object string) error

// ociUnmountFunc is the function type for unmounting OCI image mounts.
type ociUnmountFunc func(imageURL string) error

// s3MountManager manages shared S3 FUSE mounts with reference counting.
// image-manager's FUSE daemon deduplicates by endpoint+bucket+object, but
// its UnmountOSS kills the daemon directly without ref counting. This manager
// ensures the daemon is only unmounted when no sandbox references it.
type s3MountManager struct {
	mu       sync.Mutex
	entries  map[string]*imageMountEntry // key: endpoint+bucket+object
	svc      imgApi.Service              // in-process image manager
	unmountF s3UnmountFunc               // test seam
}

func newS3MountManager(svc imgApi.Service) *s3MountManager {
	if svc == nil {
		// Production callers and tests must provide a Service explicitly.
		panic("server: newS3MountManager called without an image-manager Service")
	}
	return &s3MountManager{
		entries: make(map[string]*imageMountEntry),
		svc:     svc,
		unmountF: func(endpoint, bucket, object string) error {
			return svc.UmountOSS(&imgApi.OSSUmountRequest{
				Endpoint: endpoint,
				Bucket:   bucket,
				Object:   object,
			})
		},
	}
}

func s3MountKey(cfg *runtime.S3Config) string {
	return strings.Join([]string{cfg.Endpoint, cfg.Bucket, cfg.Object}, "\x00")
}

// mountS3 acquires a shared S3 mount. If the same S3 object is already mounted
// by another sandbox, the existing path is returned without calling image-manager.
func (m *s3MountManager) mountS3(cfg *runtime.S3Config) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("s3_config is nil")
	}
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.Object == "" {
		return "", fmt.Errorf("s3_config missing required fields: endpoint=%q, bucket=%q, object=%q", cfg.Endpoint, cfg.Bucket, cfg.Object)
	}

	key := s3MountKey(cfg)

	m.mu.Lock()
	if entry, ok := m.entries[key]; ok {
		entry.refcount++
		m.mu.Unlock()
		logrus.Debugf("s3mount: reuse existing mount for %s/%s, refcount=%d", cfg.Bucket, cfg.Object, entry.refcount)
		return entry.path, nil
	}
	m.mu.Unlock()

	// First caller: mount via in-process image-manager.
	mi, err := m.svc.MountOSS(&imgApi.OSSMountRequest{
		Endpoint:        cfg.Endpoint,
		Bucket:          cfg.Bucket,
		Object:          cfg.Object,
		AccessKeyID:     cfg.AccessKeyID,
		AccessKeySecret: cfg.AccessKeySecret,
	})
	if err != nil {
		return "", fmt.Errorf("failed to mount S3 %s/%s: %w", cfg.Bucket, cfg.Object, err)
	}

	m.mu.Lock()
	// Double-check: another goroutine might have mounted while we were unlocked.
	if existing, ok := m.entries[key]; ok {
		existing.refcount++
		m.mu.Unlock()
		logrus.Debugf("s3mount: race detected for %s/%s, reusing existing", cfg.Bucket, cfg.Object)
		return existing.path, nil
	}
	m.entries[key] = &imageMountEntry{
		refcount: 1,
		path:     mi.FilePath,
	}
	m.mu.Unlock()

	logrus.Infof("s3mount: mounted %s/%s at %s", cfg.Bucket, cfg.Object, mi.FilePath)
	return mi.FilePath, nil
}

// unmountS3 releases a reference to a shared S3 mount.
// The FUSE daemon is only unmounted when refcount reaches zero.
func (m *s3MountManager) unmountS3(cfg *runtime.S3Config) error {
	if cfg == nil {
		return fmt.Errorf("s3_config is nil")
	}

	key := s3MountKey(cfg)

	m.mu.Lock()
	entry, ok := m.entries[key]
	if !ok {
		m.mu.Unlock()
		logrus.Warnf("s3mount: unmount called for unknown key %s/%s", cfg.Bucket, cfg.Object)
		return nil
	}

	entry.refcount--
	if entry.refcount > 0 {
		m.mu.Unlock()
		logrus.Debugf("s3mount: released one ref for %s/%s, refcount=%d", cfg.Bucket, cfg.Object, entry.refcount)
		return nil
	}

	delete(m.entries, key)
	m.mu.Unlock()

	logrus.Infof("s3mount: last ref released for %s/%s, unmounting", cfg.Bucket, cfg.Object)
	if err := m.unmountF(cfg.Endpoint, cfg.Bucket, cfg.Object); err != nil {
		logrus.Warnf("s3mount: failed to unmount S3 %s/%s: %v", cfg.Bucket, cfg.Object, err)
		return err
	}
	return nil
}

// cleanupAllS3Unmounts unmounts all remaining S3 mounts.
// Called during shutdown.
func (m *s3MountManager) cleanupAllS3Unmounts() {
	m.mu.Lock()
	entries := make(map[string]*imageMountEntry, len(m.entries))
	for k, v := range m.entries {
		entries[k] = v
	}
	m.entries = make(map[string]*imageMountEntry)
	m.mu.Unlock()

	for key, entry := range entries {
		parts := strings.Split(key, "\x00")
		if len(parts) != 3 {
			logrus.Warnf("s3mount: invalid key format, skipping: %q", key)
			continue
		}
		logrus.Infof("s3mount: cleanup remaining mount refcount=%d at %s", entry.refcount, entry.path)
		if err := m.unmountF(parts[0], parts[1], parts[2]); err != nil {
			logrus.Warnf("s3mount: cleanup failed for %s: %v", key, err)
		}
	}
}

// ociMountManager manages shared OCI image mounts with reference counting.
// Similar to s3MountManager, it ensures OCI images are only unmounted when
// no sandbox references them.
type ociMountManager struct {
	operations keyedlock.Locks
	mu         sync.Mutex
	entries    map[string]*imageMountEntry // key: image URL
	svc        imgApi.Service              // in-process image-manager (nil falls back to HttpClient)
	unmountF   ociUnmountFunc              // for testing injection
}

func newOciMountManager(svc imgApi.Service) *ociMountManager {
	if svc == nil {
		panic("server: newOciMountManager called without an image-manager Service")
	}
	return &ociMountManager{
		entries: make(map[string]*imageMountEntry),
		svc:     svc,
		unmountF: func(imageURL string) error {
			return imgApi.ReleaseRootfs(svc, &imgApi.OCIUmountRequest{
				ImageURL: imageURL,
			})
		},
	}
}

// mountOCI acquires a shared OCI image mount. If the same image is already mounted
// by another sandbox, the existing path is returned without calling image-manager.
func (m *ociMountManager) mountOCI(imageURL string) (string, error) {
	return m.mountOCIWithContext(context.Background(), imageURL)
}

func (m *ociMountManager) mountOCIWithContext(ctx context.Context, imageURL string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if imageURL == "" {
		return "", fmt.Errorf("image_url is empty")
	}

	// One upper entry owns exactly one lower acquire. Serialize that image's
	// full acquire/release lifecycle, including the backend call, without
	// holding the entries mutex across registry or filesystem I/O.
	unlock, err := m.operations.Acquire(ctx, imageURL)
	if err != nil {
		return "", err
	}
	defer unlock()
	m.mu.Lock()
	entry := m.entries[imageURL]
	if entry != nil && entry.refcount > 0 {
		// The image operation lock protects this entry throughout the check.
		// Do not block unrelated mounts while inspecting a cached provider.
		path := entry.path
		m.mu.Unlock()
		if err := imgApi.CheckMountPolicy(ctx, m.svc, imageURL, path); err != nil {
			return "", err
		}
		m.mu.Lock()
		entry.refcount++
		m.mu.Unlock()
		return path, nil
	}
	m.mu.Unlock()
	if entry != nil {
		// A canceled first acquire could not roll back its lower ownership.
		// Retain it and finish release before acquiring a new lower reference.
		if err := m.cleanupPending(ctx, imageURL); err != nil {
			return "", err
		}
		m.mu.Lock()
		delete(m.entries, imageURL)
		m.mu.Unlock()
	}
	resp, err := m.svc.MountOCI(ctx, &imgApi.OCIMountRequest{ImageURL: imageURL})
	if err != nil {
		return "", fmt.Errorf("failed to mount OCI image %s: %w", imageURL, err)
	}
	if err := ctx.Err(); err != nil {
		if imgApi.IsMountRecovery(ctx) {
			return "", err
		}
		cleanupErr := m.unmountF(imageURL)
		if cleanupErr != nil {
			m.mu.Lock()
			m.entries[imageURL] = &imageMountEntry{path: resp.MountPath}
			m.mu.Unlock()
		}
		return "", errors.Join(err, cleanupErr)
	}
	m.mu.Lock()
	m.entries[imageURL] = &imageMountEntry{refcount: 1, path: resp.MountPath}
	m.mu.Unlock()
	logrus.Infof("ocimount: mounted %s at %s", imageURL, resp.MountPath)
	return resp.MountPath, nil
}

// A failed detach may already have removed the mount. A later root or
// managed acquire can finish that cleanup and establish a new owner. Never
// decrement the new reference when retrying a previous volume's cleanup.
func (m *ociMountManager) cleanupPending(ctx context.Context, image string) error {
	if cleaner, ok := m.svc.(interface {
		CleanupUnowned(context.Context, string) error
	}); ok {
		return cleaner.CleanupUnowned(ctx, image)
	}
	return m.unmountF(image)
}

func (m *ociMountManager) retryUnowned(ctx context.Context) error {
	cleaner, ok := m.svc.(interface{ RetryUnowned(context.Context) error })
	if !ok {
		return nil
	}
	if err := cleaner.RetryUnowned(ctx); err != nil {
		return err
	}
	// Also retire empty upper entries left by canceled volume acquisition.
	// releaseOCI checks for replacement owners again under the per-image lock.
	m.mu.Lock()
	var empty []string
	for image, entry := range m.entries {
		if entry.refcount == 0 {
			empty = append(empty, image)
		}
	}
	m.mu.Unlock()
	for _, image := range empty {
		if err := m.releaseOCI(ctx, image, true); err != nil {
			return err
		}
	}
	return nil
}

func (m *ociMountManager) unmountOCI(imageURL string) error {
	return m.releaseOCI(context.Background(), imageURL, false)
}

func (m *ociMountManager) releaseOCI(ctx context.Context, imageURL string, retryOnly bool) error {
	if imageURL == "" {
		return nil
	}
	unlock, err := m.operations.Acquire(ctx, imageURL)
	if err != nil {
		return err
	}
	defer unlock()
	m.mu.Lock()
	entry := m.entries[imageURL]
	if entry == nil || (retryOnly && entry.refcount > 0) {
		m.mu.Unlock()
		return nil
	}
	if entry.refcount > 1 {
		entry.refcount--
		m.mu.Unlock()
		return nil
	}
	pending := entry.refcount == 0
	entry.refcount = 0
	m.mu.Unlock()
	if pending {
		err = m.cleanupPending(ctx, imageURL)
	} else {
		err = m.unmountF(imageURL)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.entries, imageURL)
	m.mu.Unlock()
	return nil
}

// cleanupAllOciUnmounts unmounts all remaining OCI image mounts.
// Called during shutdown.
func (m *ociMountManager) cleanupAllOciUnmounts() {
	m.mu.Lock()
	keys := make([]string, 0, len(m.entries))
	for key := range m.entries {
		keys = append(keys, key)
	}
	m.mu.Unlock()
	for _, key := range keys {
		unlock, _ := m.operations.Acquire(context.Background(), key)
		m.mu.Lock()
		entry := m.entries[key]
		m.mu.Unlock()
		if entry != nil {
			var err error
			if entry.refcount == 0 {
				err = m.cleanupPending(context.Background(), key)
			} else {
				err = m.unmountF(key)
			}
			if err != nil {
				m.mu.Lock()
				entry.refcount = 0
				m.mu.Unlock()
				logrus.Warnf("ocimount: cleanup failed for %s: %v", key, err)
			} else {
				m.mu.Lock()
				delete(m.entries, key)
				m.mu.Unlock()
			}
		}
		unlock()
	}
}
