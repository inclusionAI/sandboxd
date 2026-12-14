// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	imageapi "github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/store"
)

type conversionService struct {
	*fsTestImageService
	plan        imageapi.RootfsPlan
	onPreferred func() error
	probes      int
}

func (s *conversionService) ResolveRootfs(ctx context.Context, image string) (imageapi.RootfsPlan, error) {
	s.probes++
	return s.plan, nil
}

func (s *conversionService) MountOCI(ctx context.Context, req *imageapi.OCIMountRequest) (*imageapi.OCIMountResponse, error) {
	if s.onPreferred != nil && req.ImageURL == s.plan.ImageURL {
		return nil, s.onPreferred()
	}
	return s.fsTestImageService.MountOCI(ctx, req)
}

func TestConversionSwitchesOnlyNewRootsAndRestoresByDigest(t *testing.T) {
	const repo = "registry.example/rootfs@sha256:"
	original := repo + strings.Repeat("a", 64)
	converted := repo + strings.Repeat("b", 64)
	svc := &conversionService{fsTestImageService: newFSTestImageService(), plan: imageapi.RootfsPlan{ImageURL: original}}
	state := store.NewMockStore()
	m := newFSManager(svc, state)
	prepareAndCommitFS(t, m, "before")
	svc.plan = imageapi.RootfsPlan{ImageURL: converted, FallbackOCI: original}
	prepareAndCommitFS(t, m, "after")
	prepareAndCommitFS(t, m, "shared")
	require.Equal(t, 1, svc.mountCalls(original))
	require.Equal(t, 1, svc.mountCalls(converted))
	require.Equal(t, 3, svc.probes)
	// A restart must reacquire the original references without resolving
	// the tag again or submitting any conversions.
	restarted := newFSManager(svc, state)
	require.NoError(t, restarted.Restore(func(string) bool { return true }))
	require.Equal(t, 3, svc.probes)
	require.Equal(t, 2, svc.mountCalls(original))
	require.Equal(t, 2, svc.mountCalls(converted))
	require.NoError(t, restarted.Release("before"))
	require.Equal(t, 1, svc.umountCalls(original))
	require.NoError(t, restarted.Release("after"))
	require.Zero(t, svc.umountCalls(converted))
	require.NoError(t, restarted.Release("shared"))
	require.Equal(t, 1, svc.umountCalls(converted))
}

func TestConversionFallsBackBeforeStartUnlessCanceled(t *testing.T) {
	for _, cancelStart := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		svc := &conversionService{
			fsTestImageService: newFSTestImageService(),
			plan:               imageapi.RootfsPlan{ImageURL: "derived", FallbackOCI: "source"},
			onPreferred: func() error {
				if cancelStart {
					cancel()
				}
				return errors.New("bootstrap unavailable")
			},
		}
		m := newFSManager(svc)
		request := fsTestStartRequest("sandbox")
		prepared, err := m.Prepare(ctx, request)
		cancel()
		require.Equal(t, "registry.example/rootfs:latest", request.Rootfs.GetImageUrl())
		if cancelStart {
			require.ErrorIs(t, err, context.Canceled)
			require.Zero(t, svc.mountCalls("source"))
			continue
		}
		require.NoError(t, err)
		require.Equal(t, "source", prepared.source.GetImageUrl())
		require.Equal(t, 1, svc.mountCalls("source"))
		prepared.Rollback()
		require.Equal(t, 1, svc.umountCalls("source"))
	}
}

func TestCheckpointStartSkipsConversion(t *testing.T) {
	svc := &conversionService{fsTestImageService: newFSTestImageService()}
	request := fsTestStartRequest("from-checkpoint")
	request.CheckpointInfo = &runtime.CheckpointInfo{CheckpointDir: "/checkpoint"}
	prepared, err := newFSManager(svc).Prepare(context.Background(), request)
	require.NoError(t, err)
	defer prepared.Rollback()
	require.Zero(t, svc.probes)
	require.Equal(t, request.Rootfs.GetImageUrl(), prepared.source.GetImageUrl())
}

func TestRetryReleasesOncePerImage(t *testing.T) {
	backend := &ownershipBackend{}
	db := store.NewMockStore()
	before := newFSManager(imageapi.NewSharedOCIService(backend), db)
	prepareAndCommitFS(t, before, "pending")
	backend.failRelease.Store(true)
	require.ErrorContains(t, before.Release("pending"), "busy")
	require.EqualValues(t, 2, backend.unmounts.Load(), "one root and one volume")

	// Deletion intent survives a restart even if the sandbox metadata remains.
	after := newFSManager(imageapi.NewSharedOCIService(backend), db)
	require.NoError(t, after.Restore(func(string) bool { return true }))
	require.True(t, after.sandboxState["pending"].Releasing)
	require.EqualValues(t, 4, backend.unmounts.Load())
	after.retryReleases(t.Context())
	require.EqualValues(t, 6, backend.unmounts.Load())
	backend.failRelease.Store(false)
	after.retryReleases(t.Context())
	require.EqualValues(t, 8, backend.unmounts.Load())
	require.Empty(t, after.sandboxState)
	require.Empty(t, after.oci.entries)
	after.retryReleases(t.Context())
	require.EqualValues(t, 8, backend.unmounts.Load())
}
