// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/stretchr/testify/require"
)

func TestRecoveryUsesStoredIdentityRegardlessOfConfiguredSuffix(t *testing.T) {
	const tag = "registry.example/team/app:v1"
	physical := tag + conversion.NydusSuffix
	digest := "registry.example/team/app@sha256:" + strings.Repeat("a", 64)
	other := "registry.example/team/app@sha256:" + strings.Repeat("b", 64)
	for _, suffix := range []string{"", "_new", conversion.NydusSuffix} {
		w, err := NewHttpWorker(&HttpWorkerConfig{DBPath: filepath.Join(t.TempDir(), "records.db"), NydusSuffix: suffix})
		require.NoError(t, err)
		t.Cleanup(w.Close)
		require.True(t, w.validNydusReference(tag, physical))
		require.True(t, w.validNydusReference(tag, digest))
		require.False(t, w.validNydusReference(digest, other))
		require.False(t, w.validNydusReference(tag, "other.example/team/app@sha256:"+strings.Repeat("a", 64)))
		w.recordMount(digest, "nydus", other, "/original")
		_, _, err = RecoveryReference(t.Context(), w, digest)
		require.ErrorContains(t, err, "unexpected recovered Nydus")
		w.recordMount(tag, "nydus", physical, "/original")
		w.recordMount(physical, "nydus", physical, "/replacement")
		_, _, err = RecoveryReference(t.Context(), w, tag)
		require.ErrorContains(t, err, "conflicting physical mount")
		_, _, err = OrphanRecoveryReference(t.Context(), NewSharedOCIService(w), tag)
		require.ErrorIs(t, err, os.ErrNotExist)
		// Releasing the other generation cannot discard the saved identity.
		rec, err := w.mountStore.Get(physical)
		require.NoError(t, err)
		require.NoError(t, w.mountStore.deleteReleased(rec, suffix))
		saved, err := w.mountStore.Get(tag)
		require.NoError(t, err)
		require.NotNil(t, saved)
		rec.MountPoint = "/original"
		require.NoError(t, w.mountStore.Put(physical, rec))
		require.NoError(t, w.mountStore.deleteReleased(rec, suffix))
		saved, err = w.mountStore.Get(tag)
		require.NoError(t, err)
		require.Nil(t, saved)
	}
}

func TestAdoptedMountCancellationPreservesExistingOwner(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx = context.WithValue(ctx, recoveryKey{}, &MountRecord{MountPoint: "/live"})
	backend := &blockingImageService{mount: func(context.Context, *OCIMountRequest) (*OCIMountResponse, error) {
		cancel()
		return &OCIMountResponse{MountPath: "/live"}, nil
	}, unmount: func(*OCIUmountRequest) error {
		t.Error("canceled adoption detached a live filesystem")
		return nil
	}}
	service := NewSharedOCIService(backend)
	_, err := service.MountOCI(ctx, &OCIMountRequest{ImageURL: "app"})
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, service.images)
}

func TestAbortPreservesManagedMount(t *testing.T) {
	backend := &fakeSharedService{}
	s, err := ListenManagement(filepath.Join(t.TempDir(), "private", "m.sock"), backend)
	require.NoError(t, err)
	defer s.Close()
	_, err = s.AcquireOwner(t.Context(), strings.Repeat("a", 32), "image")
	require.NoError(t, err)
	s.Abort()
	s.Close()
	require.Zero(t, backend.unmounts)
	_, err = s.AcquireOwner(t.Context(), strings.Repeat("a", 32), "image")
	require.Error(t, err)
}

func TestCacheIdentityFailureDoesNotAcquireAnyOwner(t *testing.T) {
	w, err := NewHttpWorker(&HttpWorkerConfig{DBPath: filepath.Join(t.TempDir(), "records.db")})
	require.NoError(t, err)
	defer w.Close()
	w.recordMount("image", "oci", "", "/new")
	service := NewSharedOCIService(w)
	old := OCIMountResponse{MountPath: "/old"}
	service.images["image"] = &sharedOCI{response: old, refs: 1}
	req := &OCIMountRequest{ImageURL: "image"}
	_, err = service.MountOCI(t.Context(), req)
	require.ErrorContains(t, err, "cached mount identity")
	require.Equal(t, 1, service.images["image"].refs)
	managed := newManagedMounts(service)
	managed.images["image"] = &managedMount{response: old, owners: map[string]bool{"first": true}}
	_, err = managed.acquire(t.Context(), "second", req)
	require.ErrorContains(t, err, "cached mount identity")
	require.False(t, managed.images["image"].owners["second"])
	rec := &MountRecord{MountPoint: "/recovered"}
	ctx := context.WithValue(t.Context(), recoveryKey{}, rec)
	require.ErrorContains(t, CheckMountPolicy(ctx, service, "image", "/old"), "mount point changed")
}

func TestManagementStartupFencesExternalMounts(t *testing.T) {
	backend := &fakeSharedService{}
	s, err := ListenRecoveringManagement(filepath.Join(t.TempDir(), "private", "m.sock"), backend)
	require.NoError(t, err)
	defer s.Close()
	request := func() int {
		w := httptest.NewRecorder()
		body := `{"image_url":"reg.example/team/app@sha256:` + strings.Repeat("b", 64) + `","owner":"` + strings.Repeat("b", 32) + `"}`
		s.server.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/oci_mount", strings.NewReader(body)))
		return w.Code
	}
	require.Equal(t, http.StatusServiceUnavailable, request())
	require.Zero(t, backend.mounts)
	_, err = s.AcquireOwner(t.Context(), strings.Repeat("a", 32), "existing")
	require.NoError(t, err)
	s.Ready()
	require.Equal(t, http.StatusOK, request())
	require.Equal(t, 2, backend.mounts)
}

func TestRetryUnownedDoesNotDropManagedReference(t *testing.T) {
	backend := &fakeSharedService{}
	s := NewSharedOCIService(backend)
	for _, image := range []string{"uncommitted", "managed"} {
		_, err := s.MountOCI(t.Context(), &OCIMountRequest{ImageURL: image})
		require.NoError(t, err)
	}
	backend.failRelease = true
	require.Error(t, ReleaseRootfs(s, &OCIUmountRequest{ImageURL: "uncommitted"}))
	require.Error(t, s.UmountOCI(&OCIUmountRequest{ImageURL: "managed"}))
	require.Error(t, s.RetryUnowned(t.Context()))
	backend.failRelease = false
	require.NoError(t, s.RetryUnowned(t.Context()))
	require.NotContains(t, s.images, "uncommitted")
	require.Equal(t, 1, s.images["managed"].refs)
	require.NoError(t, s.UmountOCI(&OCIUmountRequest{ImageURL: "managed"}))
}

func TestMountPublicationFailsWhenStoreIsClosed(t *testing.T) {
	worker, err := NewHttpWorker(&HttpWorkerConfig{Manager: newMockManager(), DBPath: filepath.Join(t.TempDir(), "records.db")})
	require.NoError(t, err)
	worker.Close()
	require.ErrorContains(t, worker.recordMount("image", "nydus", "image", "/old"), "persist mount")
}
