//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/inclusionAI/sandboxd/pkg/volumemanager"
	"github.com/stretchr/testify/require"
)

type failedDinDDelete struct {
	*aclStartHandler
	deletes    int
	failDelete bool
	onDelete   func()
	states     []*svc.State
	listErr    error
}

func (h *failedDinDDelete) List(context.Context) ([]*svc.State, error) { return h.states, h.listErr }

func (h *failedDinDDelete) Delete(ctx context.Context, id string) error {
	h.deletes++
	if h.onDelete != nil {
		h.onDelete()
	}
	if h.failDelete && h.deletes == 1 {
		return errors.New("runtime still live")
	}
	return h.FakeRuntimeHandler.Delete(ctx, id)
}

func TestIntegrationDinDStartFilesystemOwnership(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "leases.db"))
	require.NoError(t, err)
	defer db.Close()
	iface, err := networkmanager.NewInterfaceManager(db, "10.251.0.1/16", 1, 1, config.NatBackendIptables)
	require.NoError(t, err)
	defer func() { require.NoError(t, iface.ShutDown()) }()
	for _, failure := range []string{"launch", "commit", "commit-live", "metadata", "dnat-clean", "dnat", "restart-absent", "restart-running", "restart-unknown", "published", "delete-retry", "delete-before-return", "delete-reassigned"} {
		t.Run(failure, func(t *testing.T) {
			id := "sbox-dind-rollback"
			handler := &failedDinDDelete{aclStartHandler: &aclStartHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler(), started: make(chan aclStartCall, 1)}}
			s := newTestService(t, map[string]svc.Handler{"runsc": handler})
			handler.root = s.config.RootDir
			s.store = db
			s.config.DisableCgroup = true
			s.config.RuntimeConfig.FilestoreDir = t.TempDir()
			s.volumeMgr = volumemanager.NewModule(s.config.RuntimeConfig.FilestoreDir, "", false, 1)
			s.config.DinD = &config.DinDConfig{AllowedTenants: []string{"test"}}
			s.interfaceMgr = iface
			s.networkMgr = newNetworkManager(iface, config.NatBackendIptables, false)
			s.imageMod, err = imagemanager.NewModule(imagemanager.Config{Root: t.TempDir(), ManagedPulls: true, DisableCgroup: true, OSSTemplate: "../../configs/oss.json", NydusTemplate: "../../configs/registry.json", OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json"})
			require.NoError(t, err)
			defer s.imageMod.Stop()
			images := newFSTestImageService()
			var stateStore store.DbStore = db
			if strings.HasPrefix(failure, "commit") {
				// MockStore rejects filesystem state containing this sentinel.
				id = "sbox-failed-commit"
				stateStore = store.NewMockStore()
			}
			s.fsMgr = newFSManager(images, stateStore)
			req := fsTestStartRequest(id)
			req.Runtime = "runsc"
			req.Labels = map[string]string{"adx.tenant_id": "test"}
			req.ExtraConfig = `{"dind":true,"dockerStorageMB":1}`
			req.WritableLayerLimitBytes = 8 << 20
			restart := strings.HasPrefix(failure, "restart-")
			handler.failDelete = restart || failure == "dnat" || failure == "commit-live"
			if restart || strings.HasPrefix(failure, "dnat") {
				req.Ports = []string{"invalid"}
			}
			result := make(chan error, 1)
			go func() { _, err := s.Start(t.Context(), req); result <- err }()
			bundle := filepath.Join(s.config.RootDir, "containers", id)
			meta := filepath.Join(bundle, config.SandboxMetaFile)
			select {
			case call := <-handler.started:
				// The fake wrote the real annotations. Nothing is published yet.
				require.NoFileExists(t, meta)
				require.NoDirExists(t, s.ownerDirectory(id))
				require.NotContains(t, s.fsMgr.sandboxState, id)
				pins, err := os.ReadDir(filepath.Join(s.config.DinDStateRoot(), "pending"))
				require.NoError(t, err)
				require.Len(t, pins, 1)
				if failure == "metadata" {
					require.NoError(t, os.Mkdir(meta, 0700))
				}
				if failure == "launch" {
					call.finish <- errors.New("launch failed")
				} else {
					call.finish <- nil
				}
			case err := <-result:
				t.Fatalf("Start returned before runtime launch: %v", err)
			}
			err = <-result
			switch failure {
			case "published", "delete-retry", "delete-before-return", "delete-reassigned":
				require.NoError(t, err)
				require.Zero(t, handler.deletes)
			case "launch":
				require.ErrorContains(t, err, "launch failed")
				require.Zero(t, handler.deletes)
			case "commit", "commit-live":
				require.ErrorContains(t, err, "persist filesystem state")
				require.Equal(t, 1, handler.deletes)
			case "metadata":
				require.ErrorContains(t, err, "save sandbox metadata")
				require.Equal(t, 1, handler.deletes)
			default:
				require.Error(t, err)
				require.Equal(t, 1, handler.deletes)
			}
			if handler.failDelete || failure == "published" || strings.HasPrefix(failure, "delete-") {
				require.FileExists(t, meta)
				require.FileExists(t, filepath.Join(bundle, config.SandboxSpecFile))
				require.Contains(t, s.fsMgr.sandboxState, id)
				attempt, err := s.sandboxManager.Get(id)
				require.NoError(t, err)
				path, err := s.dindOwnerPin(t.Context(), id, attempt.Metadata)
				require.NoError(t, err)
				require.FileExists(t, path)
				require.Zero(t, images.umountCalls("registry.example/rootfs:latest"))
				require.Zero(t, images.umountCalls("registry.example/data:latest"))
				if restart {
					s.sandboxManager.Stop()
					switch failure {
					case "restart-running":
						handler.states = []*svc.State{{ID: id, Status: svc.SandboxStatusRunning}}
					case "restart-unknown":
						handler.listErr = errors.New("runsc inventory unavailable")
					}
					s.sandboxManager, err = sandbox.NewManager(s.config.RootDir, s.serviceHandler, make(chan bool, 10), nil, 1000)
					require.NoError(t, err)
					defer s.sandboxManager.Stop()
					s.fsMgr = newFSManager(images, stateStore)
					require.NoError(t, s.fsMgr.Restore(func(key string) bool { return key == id }))
					require.NoError(t, s.recoverDinDCollections(t.Context()))
					active, retained, err := s.initialACLBindings()
					require.NoError(t, err)
					require.True(t, len(active) != 0 || retained[id])
					require.Equal(t, 1, handler.deletes)
					require.FileExists(t, path)
				}
				switch failure {
				case "delete-retry":
					checkDinDDeleteRetry(t, s, handler, attempt.Metadata)
				case "delete-before-return", "delete-reassigned":
					checkDinDDeleteRestart(t, s, handler, attempt.Metadata, failure == "delete-reassigned")
					iface = s.interfaceMgr
				}
				_, err = s.Delete(t.Context(), &runtime.DeleteRequest{ID: id, Timeout: 5})
				require.NoError(t, err)
				collected, err := s.collectDinDCollection(t.Context(), attempt.Metadata.DindCollectionID)
				require.NoError(t, err)
				require.True(t, collected)
			}
			require.NoFileExists(t, meta)
			require.NoDirExists(t, s.ownerDirectory(id))
			require.NotContains(t, s.fsMgr.sandboxState, id)
			_, err = s.sandboxManager.ReserveID(id)
			require.NoError(t, err)
			s.sandboxManager.ReleaseID(id)
			for _, ref := range []string{"registry.example/rootfs:latest", "registry.example/data:latest"} {
				expectedMounts := 1
				if restart {
					expectedMounts++ // Restore reattaches the existing mount.
				}
				require.Equal(t, expectedMounts, images.mountCalls(ref))
				require.Equal(t, 1, images.umountCalls(ref))
			}
		})
	}
}

// Exercise both sides of the handoff with a single pooled TAP.
func checkDinDDeleteRetry(t *testing.T, s *sandboxService, handler *failedDinDDelete, meta *runtime.SandboxMetadata) {
	ctx := t.Context()
	pending := filepath.Join(s.config.DinDStateRoot(), "pending")
	require.NoError(t, os.Rename(pending, pending+".away"))
	require.ErrorContains(t, s.deleteSandboxRuntime(ctx, meta.ID), "pin DinD deletion")
	require.NoError(t, os.Rename(pending+".away", pending))
	_, err := s.interfaceMgr.Allocate()
	require.ErrorIs(t, err, errord.ErrResourceExhausted, "a failed pin must retain the TAP")

	// Hold a read lock after ownership validation so pinning times out.
	var lock *os.File
	handler.onDelete = func() {
		lock, err = s.dindLeases().ReadLock(ctx, meta.DindCollectionID)
		require.NoError(t, err)
	}
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	require.ErrorIs(t, s.deleteSandboxRuntime(short, meta.ID), context.DeadlineExceeded)
	handler.onDelete = nil
	require.NotNil(t, lock)
	require.NoError(t, lock.Close())
	_, err = s.interfaceMgr.Allocate()
	require.ErrorIs(t, err, errord.ErrResourceExhausted, "a lock timeout must retain the TAP")

	// Interrupt final cleanup after pinning. B can now lease A's TAP.
	state := filepath.Join(s.config.RootDir, "runsc", meta.ID+"_sandbox:"+meta.ID+".state")
	require.NoError(t, os.MkdirAll(filepath.Dir(state), 0700))
	require.NoError(t, os.WriteFile(state, nil, 0600))
	require.ErrorContains(t, s.deleteSandboxRuntime(ctx, meta.ID), "cannot exclude")
	require.NoError(t, os.Remove(state))
	b, err := s.networkMgr.Prepare("runsc", "sbox-b")
	require.NoError(t, err)
	defer s.networkMgr.Release(b.resource)

	// Losing sight of the pin must not authorize a second return.
	require.NoError(t, os.Rename(pending, pending+".away"))
	require.ErrorIs(t, s.deleteSandboxRuntime(ctx, meta.ID), os.ErrNotExist)
	require.NoError(t, os.Rename(pending+".away", pending))

	done := make(chan error, 2)
	for range 2 {
		go func() { done <- s.deleteSandbox(ctx, meta.ID) }()
	}
	require.NoError(t, <-done)
	require.NoError(t, <-done)
	tap, err := net.InterfaceByName(b.config.Interface.Name)
	require.NoError(t, err)
	require.NotZero(t, tap.Flags&net.FlagUp)
	used, idle := s.interfaceMgr.Status()
	require.Equal(t, []string{b.resource}, used)
	require.Empty(t, idle)
}

// Stop with a verified release pin on either side of the TAP handoff. Reopen
// the pool on the same bridge and database, without a final lease flush.
func checkDinDDeleteRestart(t *testing.T, s *sandboxService, handler *failedDinDDelete, meta *runtime.SandboxMetadata, reassign bool) {
	t.Helper()
	ctx := t.Context()
	id := meta.ID
	root := s.config.DinDStateRoot()
	record := filepath.Join(root, "records", meta.DindCollectionID+".json")
	// Fail the record read in completeDinDDelete after the pin is published.
	handler.onDelete = func() { require.NoError(t, os.Rename(record, record+".away")) }
	require.ErrorIs(t, s.deleteSandboxRuntime(ctx, id), os.ErrNotExist)
	handler.onDelete = nil
	require.NoError(t, os.Rename(record+".away", record))
	require.NoError(t, s.dindLeases().VerifyPin(ctx, meta.DindCollectionID, s.dindReleasePath(meta.DindCollectionID)))
	_, err := s.interfaceMgr.Allocate()
	require.ErrorIs(t, err, errord.ErrResourceExhausted)

	var b *preparedNetwork
	if reassign {
		// Finish the return but interrupt bundle cleanup, then reuse the TAP.
		state := filepath.Join(s.config.RootDir, "runsc", id+"_sandbox:"+id+".state")
		require.NoError(t, os.MkdirAll(filepath.Dir(state), 0700))
		require.NoError(t, os.WriteFile(state, nil, 0600))
		require.ErrorContains(t, s.deleteSandboxRuntime(ctx, id), "cannot exclude")
		require.NoError(t, os.Remove(state))
		b, err = s.networkMgr.Prepare("runsc", "sbox-b")
		require.NoError(t, err)
	}
	s.sandboxManager.Stop()
	require.NoError(t, s.interfaceMgr.AbortStartup())
	s.dindPendingReturns.Clear()
	require.NoError(t, s.recoverPendingDinDStarts(ctx))
	s.interfaceMgr, err = networkmanager.NewInterfaceManager(s.store, "10.251.0.1/16", 1, 1, config.NatBackendIptables)
	require.NoError(t, err)
	s.networkMgr = newNetworkManager(s.interfaceMgr, config.NatBackendIptables, false)
	s.sandboxManager, err = sandbox.NewManager(s.config.RootDir, s.serviceHandler, make(chan bool, 10), nil, 1000)
	require.NoError(t, err)
	t.Cleanup(s.sandboxManager.Stop)
	require.NoError(t, s.deleteSandbox(ctx, id))
	require.NoError(t, s.deleteSandbox(ctx, id))
	if !reassign {
		b, err = s.networkMgr.Prepare("runsc", "sbox-b")
		require.NoError(t, err, "the interrupted return must not leak the only TAP")
	}
	tap, err := net.InterfaceByName(b.config.Interface.Name)
	require.NoError(t, err)
	require.NotZero(t, tap.Flags&net.FlagUp)
	used, idle := s.interfaceMgr.Status()
	require.Equal(t, []string{b.resource}, used)
	require.Empty(t, idle)
	require.NoError(t, s.networkMgr.Release(b.resource))
}
