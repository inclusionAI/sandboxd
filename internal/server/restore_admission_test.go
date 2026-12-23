// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/volumemanager"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRestoreAdmissionBoundsWorkAndCancelledWaiterHasNoPermit(t *testing.T) {
	s := &sandboxService{}
	s.config.RuntimeConfig.Runsc.RestoreConcurrency = 1
	release, err := s.acquireRestoreAdmission(context.Background(), config.RuntimeNameRunsc, "/checkpoint")
	require.NoError(t, err)
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err = s.acquireRestoreAdmission(ctx, config.RuntimeNameRunsc, "/other")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	// Cold starts and other runtimes do not consume the runsc restore slots.
	for _, request := range [][2]string{{config.RuntimeNameRunsc, ""}, {config.RuntimeNameRunc, "/checkpoint"}, {config.RuntimeNameFirecracker, "/checkpoint"}} {
		done, err := s.acquireRestoreAdmission(context.Background(), request[0], request[1])
		require.NoError(t, err)
		done()
	}
}

func TestRestoreAdmissionQueueDoesNotReserveIDOrPrepareFilesystem(t *testing.T) {
	handler := newCheckpointTestHandler()
	s := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunsc: handler})
	s.config.RuntimeConfig.Runsc.RestoreConcurrency = 1
	s.config.RuntimeConfig.FilestoreDir = t.TempDir()
	s.volumeMgr = volumemanager.NewModule(s.config.RuntimeConfig.FilestoreDir, "", false, 1)
	s.config.ManagedRuntimeRoot = t.TempDir()
	s.config.DinD = &config.DinDConfig{AllowedTenants: []string{"allowed"}}
	configureDinD(&s.config)
	release, err := s.acquireRestoreAdmission(context.Background(), config.RuntimeNameRunsc, "/held")
	require.NoError(t, err)
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := &runtime.StartRequest{
		SandboxID: "sbox-restore-queued", Runtime: config.RuntimeNameRunsc,
		WritableLayerLimitBytes: 8 << 30, ExtraConfig: `{"dind":true,"dockerStorageMB":4096}`, Labels: map[string]string{"adx.tenant_id": "allowed"},
		Network:        "none",
		Rootfs:         &runtime.RootfsConfig{Type: runtime.RootfsSrcType_LOCAL, Source: &runtime.RootfsConfig_Path{Path: t.TempDir()}},
		CheckpointInfo: &runtime.CheckpointInfo{CheckpointDir: t.TempDir()},
	}
	require.NoError(t, os.WriteFile(filepath.Join(request.CheckpointInfo.CheckpointDir, "checkpoint.img"), []byte("saved"), 0600))
	done := make(chan error, 1)
	go func() { _, err := s.Start(ctx, request); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("queued restore returned before cancellation: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	_, err = s.sandboxManager.ReserveID(request.SandboxID)
	require.NoError(t, err, "queueing must precede ID reservation")
	s.sandboxManager.ReleaseID(request.SandboxID)
	cancel()
	select {
	case err := <-done:
		require.Equal(t, codes.Canceled, status.Code(err))
	case <-time.After(time.Second):
		t.Fatal("cancelled restore did not leave the admission queue")
	}
	require.Empty(t, handler.restores)
	require.NoDirExists(t, filepath.Join(s.config.ManagedRuntimeRoot, "collections"))
}

func TestRestoreAdmissionOmittedOrZeroDoesNotLimit(t *testing.T) {
	for _, test := range []struct {
		name string
		toml string
	}{
		{name: "omitted", toml: "[plugin.runtime.runsc]\n"},
		{name: "explicit zero", toml: "[plugin.runtime.runsc]\nrestore_concurrency = 0\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &sandboxService{}
			require.NoError(t, toml.NewDecoder(strings.NewReader(test.toml)).Decode(&s.config))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			// Keep all permits outstanding to catch an implicit default cap of 16.
			for i := range 32 {
				release, err := s.acquireRestoreAdmission(ctx, config.RuntimeNameRunsc, "/checkpoint")
				require.NoError(t, err, "restore %d must not queue when throttling is disabled", i+1)
				t.Cleanup(release)
			}
		})
	}
}

func TestRestoreAdmissionReleasesCapacityAndPreservesDeadline(t *testing.T) {
	s := &sandboxService{}
	s.config.RuntimeConfig.Runsc.RestoreConcurrency = 1
	release, err := s.acquireRestoreAdmission(context.Background(), config.RuntimeNameRunsc, "/checkpoint")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	entered := make(chan func(), 1)
	go func() {
		done, err := s.acquireRestoreAdmission(ctx, config.RuntimeNameRunsc, "/other")
		if err == nil {
			entered <- done
		}
	}()
	select {
	case <-entered:
		t.Fatal("second restore exceeded the configured concurrency")
	case <-time.After(30 * time.Millisecond):
	}
	release()
	select {
	case done := <-entered:
		done()
	case <-time.After(time.Second):
		t.Fatal("released restore slot was not reused")
	}
	actual, _ := ctx.Deadline()
	require.Equal(t, deadline, actual)
}

func TestRestoreAdmissionRejectsInvalidLimitAndAlreadyCancelledContext(t *testing.T) {
	for _, limit := range []int{-1, 1025} {
		s := &sandboxService{}
		s.config.RuntimeConfig.Runsc.RestoreConcurrency = limit
		_, err := s.acquireRestoreAdmission(context.Background(), config.RuntimeNameRunsc, "/checkpoint")
		require.Error(t, err)
	}
	s := &sandboxService{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := s.acquireRestoreAdmission(ctx, config.RuntimeNameRunsc, "/checkpoint")
	require.ErrorIs(t, err, context.Canceled)
}
