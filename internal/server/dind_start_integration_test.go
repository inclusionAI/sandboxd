//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agiledragon/gomonkey/v2"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager"
	imageapi "github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/distillfs"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/inclusionAI/sandboxd/pkg/volumemanager"
	"github.com/inclusionAI/sandboxd/pkg/xpumanager"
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
			s.config.DisableCgroup = !strings.HasPrefix(failure, "delete-")
			if !s.config.DisableCgroup {
				if os.Getenv("SANDBOXD_RUN_CGROUP_INTEGRATION") == "1" {
					s.config.CgroupRootName = newTestCgroupRoot(t)
					s.config.CgroupCacheSize = 1
				}
				openDinDTestCgroups(t, s)
				require.Eventually(t, func() bool {
					_, idle := s.cgroupMgr.Status()
					return len(idle) == 1
				}, 5*time.Second, time.Millisecond)
			}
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
			if failure == "published" {
				s.xpuMgr = xpumanager.NewTestGPUManager(filepath.Join(s.config.RootDir, "containers"))
				require.Len(t, s.xpuMgr.Resources(), 1)
			}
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
			if failure == "published" {
				// A GPU-capable node can run DinD and GPU sandboxes separately.
				t.Run("gpu-only", func(t *testing.T) { checkGPUOnlyStart(t, s, handler) })
			}
		})
	}
}

func checkGPUOnlyStart(t *testing.T, s *sandboxService, handler *failedDinDDelete) {
	t.Helper()
	req := fsTestStartRequest("sbox-gpu")
	req.Runtime = config.RuntimeNameRunsc
	req.Rootfs.Source = &runtime.RootfsConfig_ImageUrl{ImageUrl: "registry.example/gpu:latest"}
	req.Mounts = nil
	req.XpuAllocations = []*runtime.XpuAllocation{{Type: " GpU ", DeviceIds: []uint32{0}}}
	result := make(chan error, 1)
	go func() { _, err := s.Start(t.Context(), req); result <- err }()
	select {
	case call := <-handler.started:
		call.finish <- nil
		require.NoError(t, <-result)
		require.NotNil(t, call.config.SpecUpdates)
		require.Contains(t, call.config.SpecUpdates.Annotations, xpumanager.AllocationAnnotation)
	case err := <-result:
		t.Fatalf("GPU-only Start returned before runtime launch: %v", err)
	}
	sb, err := s.sandboxManager.Get(req.SandboxID)
	require.NoError(t, err)
	require.Empty(t, sb.Metadata.DindCollectionID)
	require.NoError(t, s.deleteSandbox(t.Context(), req.SandboxID))
}

// Exercise both sides of the handoff with a single pooled TAP.
func checkDinDDeleteRetry(t *testing.T, s *sandboxService, handler *failedDinDDelete, meta *runtime.SandboxMetadata) {
	ctx := t.Context()
	pending := filepath.Join(s.config.DinDStateRoot(), "pending")
	leased, _ := s.cgroupMgr.Status()
	require.Len(t, leased, 1)
	require.NoError(t, s.cgroupMgr.SaveState())
	require.NoError(t, os.Rename(pending, pending+".away"))
	require.ErrorContains(t, s.deleteSandboxRuntime(ctx, meta.ID), "pin DinD deletion")
	require.NoError(t, os.Rename(pending+".away", pending))
	// The snapshot was withdrawn before the link failed. The still
	// published bundle must hold the very same slot across pool recovery.
	require.NoError(t, s.cgroupMgr.ShutDown())
	openDinDTestCgroups(t, s)
	recovered, _ := s.cgroupMgr.Status()
	require.Equal(t, leased, recovered)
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

func openDinDTestCgroups(t *testing.T, s *sandboxService) {
	t.Helper()
	leases, err := sandbox.PublishedCgroupLeases(filepath.Join(s.config.RootDir, "containers"))
	require.NoError(t, err)
	if s.config.CgroupRootName != "" {
		s.cgroupMgr, err = cgroupmanager.NewCgroupManager(s.store, s.config.ResourceConfig, 1, leases...)
	} else {
		s.cgroupMgr, err = cgroupmanager.NewTestCgroupManager(s.store, leases...)
	}
	require.NoError(t, err)
	manager := s.cgroupMgr
	t.Cleanup(func() { require.NoError(t, manager.ShutDown()) })
}

// Stop with a verified release pin on either side of the pool handoff.
// Keep a persisted cgroup lease and the same TAP, bridge and database.
func checkDinDDeleteRestart(t *testing.T, s *sandboxService, handler *failedDinDDelete, meta *runtime.SandboxMetadata, reassign bool) {
	t.Helper()
	ctx := t.Context()
	id := meta.ID
	root := s.config.DinDStateRoot()
	record := filepath.Join(root, "records", meta.DindCollectionID+".json")
	leased, _ := s.cgroupMgr.Status()
	require.Len(t, leased, 1)
	checkSnapshot := func(want ...string) {
		t.Helper()
		data, err := s.store.LoadRaw(config.CgroupBucket)
		require.NoError(t, err)
		var saved struct{ Items []string }
		require.NoError(t, json.Unmarshal(data, &saved))
		require.ElementsMatch(t, want, saved.Items)
	}
	require.NoError(t, s.cgroupMgr.SaveState())
	checkSnapshot(leased[0])
	// Fail the record read in completeDinDDelete after the pin is published.
	handler.onDelete = func() { require.NoError(t, os.Rename(record, record+".away")) }
	require.ErrorIs(t, s.deleteSandboxRuntime(ctx, id), os.ErrNotExist)
	handler.onDelete = nil
	require.NoError(t, os.Rename(record+".away", record))
	require.NoError(t, s.dindLeases().VerifyPin(ctx, meta.DindCollectionID, s.dindReleasePath(meta.DindCollectionID)))
	// Check before any final flush could hide a missing durable return.
	checkSnapshot()
	_, err := s.interfaceMgr.Allocate()
	require.ErrorIs(t, err, errord.ErrResourceExhausted)
	_, err = s.cgroupMgr.Allocate()
	require.ErrorIs(t, err, errord.ErrResourceExhausted)
	// Exercise another periodic save while the pinned return is pending.
	require.NoError(t, s.cgroupMgr.SaveState())

	startReplacement := func() {
		req := fsTestStartRequest("sbox-b")
		req.Runtime = "runsc"
		req.Rootfs.Source = &runtime.RootfsConfig_ImageUrl{ImageUrl: "registry.example/replacement:latest"}
		req.Mounts = nil
		result := make(chan error, 1)
		go func() { _, err := s.Start(ctx, req); result <- err }()
		select {
		case call := <-handler.started:
			call.finish <- nil
			require.NoError(t, <-result)
		case err := <-result:
			t.Fatalf("replacement Start failed before launch: %v", err)
		}
		require.NoError(t, s.cgroupMgr.SaveState())
	}
	if reassign {
		// Finish both returns, interrupt bundle cleanup, and reuse the pair.
		state := filepath.Join(s.config.RootDir, "runsc", id+"_sandbox:"+id+".state")
		require.NoError(t, os.MkdirAll(filepath.Dir(state), 0700))
		require.NoError(t, os.WriteFile(state, nil, 0600))
		require.ErrorContains(t, s.deleteSandboxRuntime(ctx, id), "cannot exclude")
		require.NoError(t, os.Remove(state))
		startReplacement()
	}
	s.sandboxManager.Stop()
	require.NoError(t, s.interfaceMgr.AbortStartup())
	require.NoError(t, s.cgroupMgr.ShutDown())
	s.dindPendingReturns.Clear()
	require.NoError(t, s.recoverPendingDinDStarts(ctx))
	if reassign {
		checkSnapshot(leased[0])
	} else {
		checkSnapshot()
	}
	openDinDTestCgroups(t, s)
	s.interfaceMgr, err = networkmanager.NewInterfaceManager(s.store, "10.251.0.1/16", 1, 1, config.NatBackendIptables)
	require.NoError(t, err)
	s.networkMgr = newNetworkManager(s.interfaceMgr, config.NatBackendIptables, false)
	s.sandboxManager, err = sandbox.NewManager(s.config.RootDir, s.serviceHandler, make(chan bool, 10), nil, 1000)
	require.NoError(t, err)
	t.Cleanup(s.sandboxManager.Stop)
	require.NoError(t, s.deleteSandbox(ctx, id))
	require.NoError(t, s.deleteSandbox(ctx, id))
	if !reassign {
		startReplacement()
	}
	b, err := s.sandboxManager.CollectResourceByID("sbox-b")
	require.NoError(t, err)
	require.Equal(t, leased[0], b.Resources[config.ResourceNameCgroup])
	used, idle := s.cgroupMgr.Status()
	require.Equal(t, leased, used)
	require.Empty(t, idle)
	network := b.Resources[config.ResourceNameInterface]
	endpoint, err := networkmanager.NewNetResource(network)
	require.NoError(t, err)
	tap, err := net.InterfaceByName(endpoint.Interface.Name)
	require.NoError(t, err)
	require.NotZero(t, tap.Flags&net.FlagUp)
	used, idle = s.interfaceMgr.Status()
	require.Equal(t, []string{network}, used)
	require.Empty(t, idle)
	require.NoError(t, s.deleteSandbox(ctx, "sbox-b"))
}

type gpuStartRecordingRuntime struct {
	*svc.FakeRuntimeHandler
	starts  int
	deletes int
}

func (r *gpuStartRecordingRuntime) Start(context.Context, svc.StartConfig) error {
	r.starts++
	return nil
}

func (r *gpuStartRecordingRuntime) Delete(context.Context, string) error {
	r.deletes++
	return nil
}

type gpuStartImageService struct {
	*fsTestImageService
	mount string
}

func (s *gpuStartImageService) MountOCI(ctx context.Context, req *imageapi.OCIMountRequest) (*imageapi.OCIMountResponse, error) {
	resp, err := s.fsTestImageService.MountOCI(ctx, req)
	if err != nil {
		return nil, err
	}
	resp.MountPath = s.mount
	return resp, nil
}

func TestIntegrationGPUStartRootLeaseFailure(t *testing.T) {
	handler := &gpuStartRecordingRuntime{FakeRuntimeHandler: svc.NewFakeRuntimeHandler()}
	s := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunsc: handler})
	t.Cleanup(s.sandboxManager.Stop)
	s.config.DisableCgroup = true
	patch := gomonkey.ApplyMethod(s.networkMgr, "Prepare", func(*networkManager, string, string) (*preparedNetwork, error) {
		return &preparedNetwork{config: &networkmanager.NetResource{Ip: net.ParseIP("192.0.2.1")}}, nil
	})
	t.Cleanup(patch.Reset)

	// The image service returns a prepared path, but the registered Nydus
	// daemon has no bootstrap or registry client to recover that path.
	imageRoot, mount := t.TempDir(), t.TempDir()
	configs := filepath.Join(imageRoot, "daemon_configs")
	require.NoError(t, os.Mkdir(configs, 0700))
	daemonConfig := filepath.Join(imageRoot, "fixture.json")
	require.NoError(t, os.WriteFile(daemonConfig, []byte("{}"), 0600))
	meta, err := json.Marshal(distillfs.DaemonMeta{
		ID: "fixture", SourceType: "nydus", CfgPath: daemonConfig, MountPoint: mount,
		PidFilePath: filepath.Join(imageRoot, "fixture.pid"),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(configs, "fixture.json"), meta, 0600))
	s.imageMod, err = imagemanager.NewModule(imagemanager.Config{
		Root: imageRoot, DisableCgroup: true,
		OSSTemplate: "../../configs/oss.json", NydusTemplate: "../../configs/registry.json",
		OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json",
	})
	require.NoError(t, err)
	t.Cleanup(s.imageMod.Stop)
	images := &gpuStartImageService{fsTestImageService: newFSTestImageService(), mount: mount}
	s.fsMgr = newFSManager(images, s.store)
	s.xpuMgr = xpumanager.NewTestGPUManager(filepath.Join(s.config.RootDir, "containers"))

	req := fsTestStartRequest("sbox-gpu-root-lease")
	req.Runtime = config.RuntimeNameRunsc
	req.Mounts = nil
	req.XpuAllocations = []*runtime.XpuAllocation{{Type: "gpu", DeviceIds: []uint32{0}}}
	_, err = s.Start(t.Context(), req)
	require.ErrorContains(t, err, "image mount")
	require.Zero(t, handler.starts)
	require.Zero(t, handler.deletes)
	require.Equal(t, 1, images.umountCalls(req.Rootfs.GetImageUrl()))
	require.Empty(t, s.fsMgr.sandboxState)
	require.NoFileExists(t, filepath.Join(s.config.RootDir, "containers", req.SandboxID, config.SandboxMetaFile))
	lease, err := s.xpuMgr.Acquire(t.Context(), "sbox-next", req.Runtime, req.XpuAllocations)
	require.NoError(t, err)
	require.NotNil(t, lease)
	s.xpuMgr.Release("sbox-next")

	// A failed non-XPU Start leaves only the parent of its temporary files.
	// The same custom ID must still be available to a subsequent Start.
	req.XpuAllocations = nil
	_, err = s.Start(t.Context(), req)
	require.ErrorContains(t, err, "image mount")
	require.Zero(t, handler.starts)
	require.Zero(t, handler.deletes)
	_, err = s.sandboxManager.ReserveID(req.SandboxID)
	require.NoError(t, err)
	s.sandboxManager.ReleaseID(req.SandboxID)
}
