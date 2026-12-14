// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	imageapi "github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
)

const logicalImage = "registry.example/team/runtime:v1"

var (
	sourceRef  = "registry.example/team/runtime@sha256:" + strings.Repeat("a", 64)
	siblingRef = "registry.example/team/runtime@sha256:" + strings.Repeat("b", 64)
)

type planBackend struct {
	*fsTestImageService
	root, readOnly       imageapi.RootfsPlan
	rootCalls, readCalls int
	lazy, detachFailed   bool
}

func (b *planBackend) ResolveRootfs(context.Context, string) (imageapi.RootfsPlan, error) {
	b.rootCalls++
	return b.root, nil
}
func (b *planBackend) ResolveReadOnly(context.Context, string) (imageapi.RootfsPlan, error) {
	b.readCalls++
	return b.readOnly, nil
}
func (b *planBackend) CheckDerivedMount(ref string) error {
	if ref == siblingRef && b.lazy {
		return errors.New("incompatible mount")
	}
	return nil
}
func (b *planBackend) UmountOCI(req *imageapi.OCIUmountRequest) error {
	if err := b.fsTestImageService.UmountOCI(req); err != nil {
		return err
	}
	if b.detachFailed {
		return errors.New("after detach")
	}
	return nil
}
func rootRequest(id, image string) *runtime.StartRequest {
	req := fsTestStartRequest(id)
	req.Rootfs.Source = &runtime.RootfsConfig_ImageUrl{ImageUrl: image}
	req.Mounts = nil
	return req
}
func volumeRequest(t *testing.T, id string) *runtime.StartRequest {
	req := fsTestStartRequest(id)
	req.Rootfs = &runtime.RootfsConfig{Type: runtime.RootfsSrcType_LOCAL, Source: &runtime.RootfsConfig_Path{Path: t.TempDir()}}
	req.Mounts[0].Source = &runtime.Mount_ImageUrl{ImageUrl: logicalImage}
	return req
}
func commitRequest(t *testing.T, f *fsManager, r *runtime.StartRequest) *preparedFS {
	t.Helper()
	p, err := f.Prepare(t.Context(), r)
	require.NoError(t, err)
	require.NoError(t, f.Commit(r.SandboxID, p))
	return p
}

func TestPinnedVolumeSharesExplicitRootAcrossRestart(t *testing.T) {
	for _, first := range []string{"root", "volume"} {
		t.Run(first, func(t *testing.T) {
			b := &planBackend{fsTestImageService: newFSTestImageService(), root: imageapi.RootfsPlan{ImageURL: siblingRef}, readOnly: imageapi.RootfsPlan{ImageURL: siblingRef, FallbackOCI: sourceRef}}
			state := store.NewMockStore()
			f := newFSManager(imageapi.NewSharedOCIService(b), state)
			root := commitRequest(t, f, rootRequest("root", logicalImage+"_nydus_v3"))
			vol := commitRequest(t, f, volumeRequest(t, "volume"))
			require.Equal(t, root.RootfsPath(), vol.Mounts()[0].GetHostPath())
			require.Equal(t, []string{siblingRef}, f.sandboxState["volume"].OCI)
			require.Equal(t, 1, b.mountCalls(siblingRef))
			after := newFSManager(imageapi.NewSharedOCIService(b), state)
			require.NoError(t, after.Restore(func(string) bool { return true }))
			require.Equal(t, 2, b.mountCalls(siblingRef))
			require.Equal(t, 1, b.readCalls)
			require.Equal(t, 1, b.rootCalls)
			require.NoError(t, after.Release(first))
			require.Zero(t, b.umountCalls(siblingRef))
			other := "root"
			if first == other {
				other = "volume"
			}
			require.NoError(t, after.Release(other))
			require.Equal(t, 1, b.umountCalls(siblingRef))
		})
	}
}

func TestCheckpointAndVolumesResolveWithoutSubmitting(t *testing.T) {
	b := &planBackend{fsTestImageService: newFSTestImageService(), root: imageapi.RootfsPlan{ImageURL: siblingRef}, readOnly: imageapi.RootfsPlan{ImageURL: sourceRef}}
	f := newFSManager(imageapi.NewSharedOCIService(b))
	req := rootRequest("checkpoint", logicalImage)
	req.CheckpointInfo = &runtime.CheckpointInfo{CheckpointDir: "/checkpoint"}
	req.Mounts = volumeRequest(t, "unused").Mounts
	p := commitRequest(t, f, req)
	require.Equal(t, sourceRef, p.source.GetImageUrl())
	require.Equal(t, []string{sourceRef}, p.oci)
	require.Equal(t, 1, b.readCalls, "repeated references share the same selection")
	commitRequest(t, f, volumeRequest(t, "volume"))
	require.Equal(t, 2, b.readCalls)
	require.Zero(t, b.rootCalls)
	require.Zero(t, b.mountCalls(siblingRef))
	require.NoError(t, f.Release("checkpoint"))
	require.NoError(t, f.Release("volume"))
}

func TestDerivedMountRechecksPolicyWhenSharing(t *testing.T) {
	for _, route := range []string{"root", "shared", "volume"} {
		t.Run(route, func(t *testing.T) {
			b := &planBackend{fsTestImageService: newFSTestImageService(), root: imageapi.RootfsPlan{ImageURL: siblingRef}, readOnly: imageapi.RootfsPlan{ImageURL: siblingRef}}
			shared := imageapi.NewSharedOCIService(b)
			f := newFSManager(shared)
			// Simulate a direct digest winning the race after the sibling probe.
			switch route {
			case "root":
				commitRequest(t, f, rootRequest("owner", siblingRef))
			case "shared":
				_, err := shared.MountOCI(t.Context(), &imageapi.OCIMountRequest{ImageURL: siblingRef})
				require.NoError(t, err)
			case "volume":
				commitRequest(t, f, volumeRequest(t, "owner"))
			}
			b.lazy = true
			b.root.FallbackOCI = sourceRef
			b.readOnly.FallbackOCI = sourceRef
			if route == "volume" {
				p := commitRequest(t, f, volumeRequest(t, "derived"))
				require.Equal(t, []string{sourceRef}, p.oci)
			} else {
				p := commitRequest(t, f, rootRequest("derived", logicalImage))
				require.Equal(t, sourceRef, p.source.GetImageUrl())
			}
			require.NoError(t, f.Release("derived"))
			require.Equal(t, 1, b.umountCalls(sourceRef))
			require.Zero(t, b.umountCalls(siblingRef))
			if route == "shared" {
				require.NoError(t, shared.UmountOCI(&imageapi.OCIUmountRequest{ImageURL: siblingRef}))
			} else {
				require.NoError(t, f.Release("owner"))
			}
			require.Equal(t, 1, b.umountCalls(siblingRef))
		})
	}
}

func TestFailedVolumeReleaseCannotInvalidateNewRoot(t *testing.T) {
	b := &planBackend{fsTestImageService: newFSTestImageService(), root: imageapi.RootfsPlan{ImageURL: sourceRef}, readOnly: imageapi.RootfsPlan{ImageURL: sourceRef}}
	f := newFSManager(imageapi.NewSharedOCIService(b))
	commitRequest(t, f, volumeRequest(t, "old"))
	b.detachFailed = true
	require.ErrorContains(t, f.Release("old"), "after detach")
	_, err := f.Prepare(t.Context(), rootRequest("blocked", sourceRef))
	require.ErrorContains(t, err, "after detach")
	b.detachFailed = false
	commitRequest(t, f, rootRequest("fresh", sourceRef))
	require.Equal(t, 2, b.mountCalls(sourceRef), "must remount after metadata failure")
	before := b.umountCalls(sourceRef)
	require.NoError(t, f.Release("old"))
	require.Equal(t, before, b.umountCalls(sourceRef), "retry must not release the replacement")
	require.NoError(t, f.Release("fresh"))
	require.Equal(t, before+1, b.umountCalls(sourceRef))
}

type recoveryBackend struct {
	*fsTestImageService
	missing string
}

func (b *recoveryBackend) RecoverImage(ctx context.Context, image string) (context.Context, string, error) {
	if image == b.missing {
		return ctx, "", os.ErrNotExist
	}
	return ctx, image, nil
}

func TestLiveRecoveryDoesNotRollBackExistingMounts(t *testing.T) {
	state := store.NewMockStore()
	before := newFSManager(newFSTestImageService(), state)
	prepareAndCommitFS(t, before, "live")
	prepareAndCommitFS(t, before, "orphan")
	after := &recoveryBackend{fsTestImageService: newFSTestImageService(), missing: "registry.example/data:latest"}
	f := newFSManager(imageapi.NewSharedOCIService(after), state)
	require.ErrorIs(t, f.Restore(func(id string) bool { return id == "live" }), os.ErrNotExist)
	require.Equal(t, 1, after.mountCalls("registry.example/rootfs:latest"))
	require.Zero(t, after.umountCalls("registry.example/rootfs:latest"), "a failed volume must not detach a running sandbox's root")
}

func TestOrphansShareRecoveryBeforeCleanup(t *testing.T) {
	for _, missing := range []string{"", "registry.example/rootfs:latest"} {
		state := store.NewMockStore()
		before := newFSManager(newFSTestImageService(), state)
		prepareAndCommitFS(t, before, "orphan-a")
		prepareAndCommitFS(t, before, "orphan-b")
		after := &recoveryBackend{fsTestImageService: newFSTestImageService(), missing: missing}
		f := newFSManager(imageapi.NewSharedOCIService(after), state)
		require.NoError(t, f.Restore(func(string) bool { return false }))
		require.Empty(t, f.sandboxState)
		require.Equal(t, 1, after.umountCalls("registry.example/data:latest"))
		if missing == "" {
			require.Equal(t, 1, after.umountCalls("registry.example/rootfs:latest"))
		} else {
			require.Zero(t, after.umountCalls(missing))
		}
	}
}
