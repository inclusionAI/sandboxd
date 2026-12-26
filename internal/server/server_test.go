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
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/firecrackerproto"
	"github.com/inclusionAI/sandboxd/internal/langrtmanager"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageconfig"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/inclusionAI/sandboxd/pkg/resourcemanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/firecracker"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/inclusionAI/sandboxd/pkg/volumemanager"
	"github.com/inclusionAI/sandboxd/pkg/xpumanager"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// newTestService creates an sandboxService with a real sandbox.Manager backed by a temp dir.
func newTestService(t *testing.T, handlers map[string]svc.Handler) *sandboxService {
	t.Helper()

	tmpDir := t.TempDir()

	handlerMap := cmap.New[svc.Handler]()
	runtimeBinary := make(map[string]string)
	for name, h := range handlers {
		handlerMap.Set(name, h)
		runtimeBinary[name] = "/fake/" + name
	}

	healthChan := make(chan bool, 10)

	cm, err := sandbox.NewManager(tmpDir, handlerMap, healthChan, nil, 1000)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	s := &sandboxService{
		config: config.Config{
			RootDir: tmpDir,
			PluginConfig: config.PluginConfig{
				RuntimeConfig: config.RuntimeConfig{
					RuntimeBinary: runtimeBinary,
				},
			},
		},
		serviceHandler:                    handlerMap,
		sandboxManager:                    cm,
		store:                             store.NewMockStore(),
		UnimplementedSandboxServiceServer: runtime.UnimplementedSandboxServiceServer{},
		fsMgr:                             newFSManager(nil),
		networkMgr:                        newNetworkManager(nil, "", false),
	}
	s.ready.Store(true)
	s.recoveryReady.Store(true)
	return s
}

func TestMergeStartEnvsImagePath(t *testing.T) {
	const requestPath = "/usr/bin:/bin"
	const imagePath = "/opt/verifier-env/bin:/usr/bin:/bin"
	requestEnvs := map[string]string{
		"PATH": requestPath,
		"MODE": "request",
	}
	for _, tc := range []struct {
		name            string
		imageEnvs       []string
		preferImagePath bool
		wantPaths       []string
	}{
		{
			name:      "legacy request override",
			imageEnvs: []string{"PATH=" + imagePath},
			wantPaths: []string{imagePath, requestPath},
		},
		{
			name:            "image path preferred",
			imageEnvs:       []string{"PATH=" + imagePath},
			preferImagePath: true,
			wantPaths:       []string{imagePath},
		},
		{
			name:            "empty image path preferred",
			imageEnvs:       []string{"PATH="},
			preferImagePath: true,
			wantPaths:       []string{""},
		},
		{
			name:            "request fallback if image has no path",
			imageEnvs:       []string{"PATH"},
			preferImagePath: true,
			wantPaths:       []string{requestPath},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imageEnvs := append(tc.imageEnvs, "MODE=image", "IMAGE_ONLY=a=b", "NVIDIA_VISIBLE_DEVICES=all")
			envs := mergeStartEnvs(imageEnvs, requestEnvs, tc.preferImagePath, nil)
			var paths, modes []string
			var imageOnly string
			for _, env := range envs {
				switch env.Key {
				case "PATH":
					paths = append(paths, env.Value)
				case "MODE":
					modes = append(modes, env.Value)
				case "IMAGE_ONLY":
					imageOnly = env.Value
				default:
					t.Errorf("unexpected variable %q", env.Key)
				}
			}
			require.Equal(t, tc.wantPaths, paths)
			require.Equal(t, []string{"image", "request"}, modes)
			require.Equal(t, "a=b", imageOnly)
		})
	}
}

func TestAscendEnvironmentReservationIsAllocationScoped(t *testing.T) {
	for _, allocated := range []bool{false, true} {
		t.Run(fmt.Sprintf("allocated=%v", allocated), func(t *testing.T) {
			var allocations []*runtime.XpuAllocation
			if allocated {
				allocations = []*runtime.XpuAllocation{{Type: "npu"}}
			}
			envs := mergeStartEnvs([]string{"ASCEND_RT_VISIBLE_DEVICES=image"}, nil, false, allocations)
			if allocated {
				require.Empty(t, envs)
			} else {
				require.Equal(t, []*runtime.KeyValue{{Key: "ASCEND_RT_VISIBLE_DEVICES", Value: "image"}}, envs)
			}

			s := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler()})
			response, err := s.Start(context.Background(), &runtime.StartRequest{
				Runtime: config.RuntimeNameRunsc, Rootfs: &runtime.RootfsConfig{},
				Envs:           map[string]string{"ASCEND_RT_VISIBLE_DEVICES": "request"},
				XpuAllocations: allocations,
				// Stop at label validation after checking request environment values.
				Labels: map[string]string{xpumanager.AllocationAnnotation: "reserved"},
			})
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			if allocated {
				require.Contains(t, response.Message, "environment variable")
			} else {
				require.Contains(t, response.Message, "label")
			}
		})
	}
}

func TestWait(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})

	const id = "sbox-test-wait"
	// Wait now reads the terminal state maintained by the sandbox
	// manager rather than calling runtime.Wait directly. Stage a sandbox
	// that has already exited so the RPC can resolve via the fast path.
	assert.NoError(t, s.sandboxManager.StoreMetadata(id, &runtime.SandboxMetadata{
		ID:             id,
		RuntimeHandler: "runsc",
	}))
	assert.NoError(t, s.sandboxManager.SetExit(id, 0, time.Now().Format(time.RFC3339Nano), false))

	resp, err := s.Wait(context.Background(), &runtime.WaitRequest{ID: id})
	assert.NoError(t, err)
	assert.Equal(t, int32(0), resp.ExitCode)
}

func TestWait_NotFound(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := s.Wait(ctx, &runtime.WaitRequest{ID: "sbox-no-such"})
	assert.Error(t, err)
}

type backendWaitError struct {
	svc.FakeRuntimeHandler
	err error
}

func (h *backendWaitError) Wait(context.Context, string) (svc.Exit, error) {
	return svc.Exit{}, h.err
}

// Exercise the generated client and the HTTP/2 transport, including response
// headers on success and their absence on an unsuccessful RPC.
func TestWaitAndListExitReason(t *testing.T) {
	service := newTestService(t, map[string]svc.Handler{
		"runsc":    svc.NewFakeRuntimeHandler(),
		"kata":     &backendWaitError{err: status.Error(codes.NotFound, "shim task absent")},
		"internal": &backendWaitError{err: status.Error(codes.Internal, "backend observer failed")},
	})
	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	service.RegisterServer(server)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///sandboxd", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := runtime.NewSandboxServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const legacyMessage = "sandbox was oom-killed by the kernel (memory cgroup limit exceeded)"
	const finished = "2026-05-08T00:00:42Z"

	for _, tc := range []struct {
		name, legacyStatus, header, message string
		reason                              runtime.SandboxExitReason
		oom                                 bool
	}{
		{name: "exit-137", reason: runtime.SandboxExitReason_SANDBOX_EXIT_REASON_EXITED, header: "exited"},
		{name: "oom", oom: true, reason: runtime.SandboxExitReason_SANDBOX_EXIT_REASON_OOM_KILLED, header: "oom_killed", message: legacyMessage},
		{name: "runtime-stop", legacyStatus: `{"Version":"v1","FinishedAt":"2026-05-08T00:00:42Z","ExitCode":137,"exit_source":"runtime_stopped"}`, reason: runtime.SandboxExitReason_SANDBOX_EXIT_REASON_RUNTIME_STOPPED, header: "runtime_stopped", message: "sandbox runtime stopped before reporting the workload exit status"},
		{name: "image-mount-lost", legacyStatus: `{"Version":"v1","FinishedAt":"2026-05-08T00:00:42Z","ExitCode":137,"exit_source":"monitor","image_mount_lost":true}`, reason: runtime.SandboxExitReason_SANDBOX_EXIT_REASON_RUNTIME_STOPPED, header: "image_mount_lost", message: "sandbox root image mount was disconnected"},
		{name: "legacy-oom", legacyStatus: `{"Version":"v1","FinishedAt":"2026-05-08 00:00:42 +0000 UTC m=+1.5","ExitCode":137,"oom_killed":true}`, reason: runtime.SandboxExitReason_SANDBOX_EXIT_REASON_OOM_KILLED, header: "oom_killed", message: legacyMessage},
		{name: "legacy-unclassified", legacyStatus: `{"Version":"v1","FinishedAt":"2026-05-08 00:00:42 +0000 UTC","ExitCode":137}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "sbox-" + tc.name
			if tc.legacyStatus != "" {
				dir := filepath.Join(service.config.RootDir, "containers", id)
				require.NoError(t, os.MkdirAll(dir, 0755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxStatusFile), []byte(tc.legacyStatus), 0600))
			}
			storeSandboxForDelete(t, service, id)
			if tc.legacyStatus == "" {
				require.NoError(t, service.sandboxManager.SetExit(id, 137, finished, tc.oom))
			}
			var headers metadata.MD
			wait, err := client.Wait(ctx, &runtime.WaitRequest{ID: id}, grpc.Header(&headers))
			require.NoError(t, err)
			require.Equal(t, tc.reason, wait.ExitReason)
			require.EqualValues(t, 137, wait.ExitCode)
			require.Equal(t, tc.message, wait.Message)
			if tc.header == "" {
				require.Empty(t, headers.Get("sandboxd-exit-reason"))
			} else {
				require.Equal(t, []string{tc.header}, headers.Get("sandboxd-exit-reason"))
			}
			list, err := client.List(ctx, &runtime.ListSandboxesRequest{ID: id})
			require.NoError(t, err)
			require.Len(t, list.Sandboxes, 1)
			got := list.Sandboxes[0]
			require.Equal(t, runtime.SandboxState_SANDBOX_STATE_EXITED, got.State)
			require.Equal(t, wait.ExitReason, got.ExitReason)
			require.Equal(t, wait.ExitCode, got.ExitCode)
			require.Equal(t, time.Date(2026, 5, 8, 0, 0, 42, 0, time.UTC).Unix(), got.FinishedAt)
		})
	}
	const running = "sbox-no-monitor"
	storeSandboxForDelete(t, service, running)
	list, err := client.List(ctx, &runtime.ListSandboxesRequest{ID: running})
	require.NoError(t, err)
	require.Equal(t, runtime.SandboxExitReason_SANDBOX_EXIT_REASON_UNSPECIFIED, list.Sandboxes[0].ExitReason)
	for id, code := range map[string]codes.Code{"": codes.InvalidArgument, "sbox-missing": codes.NotFound, running: codes.Unavailable} {
		var headers metadata.MD
		wait, err := client.Wait(ctx, &runtime.WaitRequest{ID: id}, grpc.Header(&headers))
		require.Equal(t, code, status.Code(err))
		require.Nil(t, wait)
		require.Empty(t, headers.Get("sandboxd-exit-reason"))
	}
	for backend, diagnostic := range map[string]string{"kata": "shim task absent", "internal": "backend observer failed"} {
		id := "sbox-" + backend
		meta := &runtime.SandboxMetadata{ID: id, RuntimeHandler: backend}
		require.NoError(t, service.sandboxManager.StoreMetadata(id, meta))
		service.sandboxManager.ReceiveEvent(sandbox.Event{Type: sandbox.EventTypeCreate, SandboxID: id, MetaData: meta})
		var headers metadata.MD
		response, err := client.Wait(ctx, &runtime.WaitRequest{ID: id}, grpc.Header(&headers))
		require.Nil(t, response)
		require.Equal(t, codes.Unavailable, status.Code(err))
		require.ErrorContains(t, err, diagnostic)
		require.Empty(t, headers.Get("sandboxd-exit-reason"))
	}

}

func TestResetMetadataIfResourceStateIncompatible_RemovesLegacyResourceState(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "metadata.db")
	db := store.NewStoreImp(storePath)
	assert.NoError(t, db.StoreRaw(config.CgroupBucket, []byte{0x0b, 0x0a, 0x05}))

	assert.NoError(t, db.Close())
	assert.NoError(t, resetMetadataIfResourceStateIncompatible(storePath))
	assert.NoFileExists(t, storePath)
}

func TestResetMetadataIfResourceStateIncompatible_KeepsJSONResourceState(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "metadata.db")
	db := store.NewStoreImp(storePath)
	assert.NoError(t, db.StoreRaw(config.CgroupBucket, []byte(`{"items":["/akernel/abc"]}`)))
	assert.NoError(t, db.StoreRaw(config.BridgeIpBucket, []byte(`{"items":["{\"ip\":\"172.17.0.2\"}"]}`)))

	assert.NoError(t, db.Close())
	assert.NoError(t, resetMetadataIfResourceStateIncompatible(storePath))
	assert.FileExists(t, storePath)
}

func TestList_Empty(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})

	resp, err := s.List(context.Background(), &runtime.ListSandboxesRequest{})
	assert.NoError(t, err)
	assert.Empty(t, resp.Sandboxes)
}

func TestListAvailableRuntimes(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"other":       svc.NewFakeRuntimeHandler(),
		"firecracker": &firecracker.Handler{},
	})
	s.config.PluginConfig.RuntimeConfig.RuntimeBinary["unavailable"] = "/fake/unavailable"

	resp, err := s.ListAvailableRuntimes(
		context.Background(),
		&runtime.ListAvailableRuntimesRequest{},
	)
	assert.NoError(t, err)
	assert.Equal(t, []string{"firecracker", "other"}, resp.RuntimeClasses)
	assert.Equal(t, []*runtime.RuntimeInfo{
		{
			RuntimeClass:              "firecracker",
			SupportsHostPathCreation:  true,
			SupportsCheckpointRestore: true,
			CheckpointHandoffPath:     firecrackerproto.CheckpointHandoffPath,
			RestoreEnvPath:            firecrackerproto.RestoreEnvPath,
		},
		{RuntimeClass: "other", SupportsHostPathCreation: true},
	}, resp.Runtimes)
}

func TestListAvailableRuntimesWithUnavailableSandboxMemoryObservation(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	module, err := resourcemanager.NewModule(
		filepath.Join(t.TempDir(), "resource.sock"), resourcemanager.ProviderCgroup,
	)
	require.NoError(t, err)
	module.SetSandboxMemoryUsage(func() (uint64, error) {
		return 0, errors.New("cgroup v1 hierarchical accounting is disabled")
	})
	require.NoError(t, module.Start())
	t.Cleanup(module.Stop)
	s.resourceMod = module
	require.Eventually(t, func() bool {
		_, memory := module.Capacity()
		return memory > 0
	}, 2*time.Second, 10*time.Millisecond)

	require.True(t, s.Ready())
	resp, err := s.ListAvailableRuntimes(context.Background(), &runtime.ListAvailableRuntimesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{config.RuntimeNameRunsc}, resp.RuntimeClasses)
}

func TestDistillFSRecoveryGatesNewSandboxTraffic(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})
	s.recoveryReady.Store(false)

	assert.False(t, s.Healthy())
	_, err := s.ListAvailableRuntimes(
		context.Background(),
		&runtime.ListAvailableRuntimesRequest{},
	)
	assert.Error(t, err)
	_, err = s.Start(context.Background(), &runtime.StartRequest{})
	assert.Error(t, err)
}

func TestStatsFailsWhenCgroupManagementIsDisabled(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	s.config.DisableCgroup = true

	_, err := s.Stats(context.Background(), &runtime.StatsRequest{ID: "sbox-test"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestStartRejectsWritableLayerLimitForKata(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameKata: svc.NewFakeRuntimeHandler(),
	})
	_, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime:                 config.RuntimeNameKata,
		Rootfs:                  &runtime.RootfsConfig{},
		WritableLayerLimitBytes: 1 << 30,
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestStartRejectsInjectEntrypointForNonImageRootfs(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	response, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime:          config.RuntimeNameRunsc,
		Rootfs:           &runtime.RootfsConfig{Type: runtime.RootfsSrcType_LOCAL},
		InjectEntrypoint: "/run/yuanrong/image-process.json",
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, response.Message, "requires an OCI or Nydus image rootfs")
}

func TestStartRejectsInvalidInjectEntrypointPath(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	response, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime: config.RuntimeNameRunsc,
		Rootfs: &runtime.RootfsConfig{
			Type: runtime.RootfsSrcType_IMAGE,
			Source: &runtime.RootfsConfig_ImageUrl{
				ImageUrl: "example.invalid/rootfs:latest",
			},
		},
		InjectEntrypoint: "relative.json",
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, response.Message, "must be absolute")
}

func TestStartRejectsImageProcessMountConflict(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	response, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime: config.RuntimeNameRunsc,
		Rootfs: &runtime.RootfsConfig{
			Type: runtime.RootfsSrcType_IMAGE,
			Source: &runtime.RootfsConfig_ImageUrl{
				ImageUrl: "example.invalid/rootfs:latest",
			},
		},
		InjectEntrypoint: "/run/yuanrong/image-process.json",
		Mounts:           []*runtime.Mount{{Target: "/run"}},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, response.Message, "conflicts with managed image process config")
}

func TestStartRejectsWritableLayerLimitForRunc(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunc: svc.NewFakeRuntimeHandler(),
	})
	_, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime:                 config.RuntimeNameRunc,
		Rootfs:                  &runtime.RootfsConfig{},
		WritableLayerLimitBytes: 1 << 30,
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestStartRejectsFirecrackerOCIImageBeforeFilesystemPrepare(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameFirecracker: &firecracker.Handler{},
	})
	response, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime: config.RuntimeNameFirecracker,
		Rootfs: &runtime.RootfsConfig{
			Type: runtime.RootfsSrcType_IMAGE,
			Source: &runtime.RootfsConfig_ImageUrl{
				ImageUrl: "example.invalid/rootfs:latest",
			},
		},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, response.Message, "OCI image rootfs requires virtio-fs")
}

func TestStartRejectsXPUForUnsupportedRuntimes(t *testing.T) {
	for _, runtimeName := range []string{
		config.RuntimeNameKata,
		config.RuntimeNameFirecracker,
	} {
		t.Run(runtimeName, func(t *testing.T) {
			s := newTestService(t, map[string]svc.Handler{
				runtimeName: svc.NewFakeRuntimeHandler(),
			})
			response, err := s.Start(context.Background(), &runtime.StartRequest{
				Runtime:        runtimeName,
				Rootfs:         &runtime.RootfsConfig{},
				XpuAllocations: []*runtime.XpuAllocation{{}},
			})
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Contains(t, response.Message, "XPU allocations require runtime")
		})
	}
}

func TestStartRejectsXPUWhenManagerIsUnavailable(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunc: svc.NewFakeRuntimeHandler(),
	})
	response, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime:        config.RuntimeNameRunc,
		Rootfs:         &runtime.RootfsConfig{},
		XpuAllocations: []*runtime.XpuAllocation{{Type: "npu"}},
	})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, response.Message, "XPU manager is not configured")
}

func TestStartPreservesXPUErrorStatuses(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunc:  svc.NewFakeRuntimeHandler(),
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	defer s.sandboxManager.Stop()
	directory := t.TempDir()
	adapter := filepath.Join(directory, "adapter")
	profile := filepath.Join(directory, "mounts.json")
	require.NoError(t, os.WriteFile(profile, []byte(`{"default":[]}`), 0600))
	require.NoError(t, os.WriteFile(adapter, []byte(`#!/bin/sh
case "$1" in
  version) printf '%s' '{"schema_version":1,"provider_version":"fake-v1"}' ;;
  discover) printf '%s' '{"schema_version":1,"provider_version":"fake-v1","devices":[{"scheduler_id":0,"logic_id":0,"device_node_id":0,"stable_id":"die-0","product_model":"ascend310p3","runtime_family":"Ascend310P","healthy":true}]}' ;;
  *) exit 3 ;;
esac
`), 0700))
	const leaseOwner = "sbox-existing-npu-owner"
	leaseDir := filepath.Join(directory, leaseOwner)
	require.NoError(t, os.MkdirAll(leaseDir, 0700))
	lease := `{"schema_version":2,"sandbox_id":"` + leaseOwner + `","type":"npu","runtime":"runc","product_model":"ascend310p3","scheduler_ids":[0],"stable_ids":["die-0"],"provider":"ascend-cdi","provider_version":"fake-v1"}`
	spec, err := json.Marshal(map[string]any{"annotations": map[string]string{xpumanager.AllocationAnnotation: lease}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(leaseDir, config.SandboxSpecFile), spec, 0600))
	s.xpuMgr = xpumanager.New("", true, directory, config.XPUConfig{
		Ascend: config.AscendConfig{Enabled: true, Adapter: adapter, MountProfile: profile},
	})
	s.xpuMgr.SetRuntimeAvailable(func(name string) bool { return s.checkRuntimeAdmission(name) == nil })
	require.Len(t, s.xpuMgr.Resources(), 1)
	// Reach XPU acquisition without requiring host cgroups or network setup.
	originalResources := config.RuntimeResources[config.RuntimeNameRunc]
	config.RuntimeResources[config.RuntimeNameRunc] = []string{}
	t.Cleanup(func() { config.RuntimeResources[config.RuntimeNameRunc] = originalResources })
	response, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime: config.RuntimeNameRunc,
		Rootfs: &runtime.RootfsConfig{Type: runtime.RootfsSrcType_LOCAL,
			Source: &runtime.RootfsConfig_Path{Path: t.TempDir()}},
		XpuAllocations: []*runtime.XpuAllocation{{Type: "npu", DeviceIds: []uint32{0}}},
	})
	require.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
	require.Contains(t, response.Message, "already leased")
	require.NotContains(t, response.Message, leaseOwner)
	require.NotContains(t, status.Convert(err).Message(), leaseOwner)
	config.RuntimeResources[config.RuntimeNameRunc] = originalResources
	s.sandboxManager.SetRuntimeReconciler(config.RuntimeNameRunc, func(context.Context, []*svc.State) error {
		return errors.New("recovery pending")
	})
	require.Empty(t, s.xpuMgr.Resources())
	for _, test := range []struct {
		name        string
		runtime     string
		allocations []*runtime.XpuAllocation
		code        codes.Code
	}{
		{"plain runc", config.RuntimeNameRunc, nil, codes.Unavailable},
		{"NPU runc", config.RuntimeNameRunc, []*runtime.XpuAllocation{{Type: "npu", DeviceIds: []uint32{0}}}, codes.Unavailable},
		{"NPU runsc", config.RuntimeNameRunsc, []*runtime.XpuAllocation{{Type: "npu", DeviceIds: []uint32{0}}}, codes.InvalidArgument},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := s.Start(context.Background(), &runtime.StartRequest{
				Runtime: test.runtime, Rootfs: &runtime.RootfsConfig{}, XpuAllocations: test.allocations,
			})
			require.Equal(t, test.code, status.Code(err), "%v", err)
		})
	}
}

func TestStartRejectsEnableKVMForRunsc(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	response, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime:     config.RuntimeNameRunsc,
		Rootfs:      &runtime.RootfsConfig{},
		ExtraConfig: `{"enableKVM":true}`,
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, response.Message, "enableKVM")
}

func TestStartRejectsNetworkStackForRunc(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunc: svc.NewFakeRuntimeHandler(),
	})
	response, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime:     config.RuntimeNameRunc,
		Rootfs:      &runtime.RootfsConfig{},
		ExtraConfig: `{"networkStack":"netstack"}`,
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, response.Message, "networkStack")
}

func TestStartRejectsWritableLayerLimitWithoutFilestore(t *testing.T) {
	for _, runtimeName := range []string{
		config.RuntimeNameRunsc,
		config.RuntimeNameFirecracker,
	} {
		t.Run(runtimeName, func(t *testing.T) {
			s := newTestService(t, map[string]svc.Handler{
				runtimeName: svc.NewFakeRuntimeHandler(),
			})
			_, err := s.Start(context.Background(), &runtime.StartRequest{
				Runtime:                 runtimeName,
				Rootfs:                  &runtime.RootfsConfig{},
				WritableLayerLimitBytes: 1 << 30,
			})
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		})
	}
}

func TestStartNormalizesRootfsWritableLayerLimit(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameKata: svc.NewFakeRuntimeHandler(),
	})
	_, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime: config.RuntimeNameKata,
		Rootfs: &runtime.RootfsConfig{
			WritableLayerSizeBytes: 1 << 30,
		},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestStartRejectsConflictingWritableLayerLimits(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	_, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime: config.RuntimeNameRunsc,
		Rootfs: &runtime.RootfsConfig{
			WritableLayerSizeBytes: 2 << 30,
		},
		WritableLayerLimitBytes: 1 << 30,
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestStartDoesNotApplyWritableLayerAdmission(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		config.RuntimeNameRunsc: svc.NewFakeRuntimeHandler(),
	})
	filestoreDir := t.TempDir()
	s.volumeMgr = volumemanager.NewModule(filestoreDir, "", false, 2)
	s.config.FilestoreDir = filestoreDir

	// Force a deterministic failure immediately after the writable-layer
	// capability checks. Even the maximum uint64 request must reach the runtime
	// check because aggregate storage admission belongs to the scheduler.
	s.serviceHandler.Remove(config.RuntimeNameRunsc)
	_, err := s.Start(context.Background(), &runtime.StartRequest{
		Runtime:                 config.RuntimeNameRunsc,
		Rootfs:                  &runtime.RootfsConfig{},
		WritableLayerLimitBytes: ^uint64(0),
	})
	assert.ErrorContains(t, err, "runtime handler \"runsc\" is not supported")
}

func TestList_ById_NotFound(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})

	_, err := s.List(context.Background(), &runtime.ListSandboxesRequest{
		ID: "sbox-nonexistent",
	})
	assert.Error(t, err)
}

func TestList_WithStoredContainer(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})

	sandboxID := "sbox-test-list-001"
	meta := &runtime.SandboxMetadata{
		ID:             sandboxID,
		RuntimeHandler: "runsc",
		Labels:         map[string]string{"env": "test"},
		Stdout:         "/tmp/stdout.log",
		Stderr:         "/tmp/stderr.log",
	}

	assert.NoError(t, s.sandboxManager.StoreMetadata(sandboxID, meta))
	time.Sleep(200 * time.Millisecond)

	resp, err := s.List(context.Background(), &runtime.ListSandboxesRequest{})
	assert.NoError(t, err)
	assert.GreaterOrEqual(t, len(resp.Sandboxes), 1)

	found := false
	for _, c := range resp.Sandboxes {
		if c.ID == sandboxID {
			found = true
			assert.Equal(t, "runsc", c.Runtime)
			break
		}
	}
	assert.True(t, found, "stored sandbox should appear in list")
}

func TestList_ByLabel(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})

	sandboxID := "sbox-test-label-001"
	meta := &runtime.SandboxMetadata{
		ID:             sandboxID,
		RuntimeHandler: "runsc",
		Labels:         map[string]string{"app": "myapp"},
	}
	assert.NoError(t, s.sandboxManager.StoreMetadata(sandboxID, meta))
	time.Sleep(200 * time.Millisecond)

	// Match label
	resp, err := s.List(context.Background(), &runtime.ListSandboxesRequest{
		Selector: map[string]string{"app": "myapp"},
	})
	assert.NoError(t, err)
	found := false
	for _, c := range resp.Sandboxes {
		if c.ID == sandboxID {
			found = true
		}
	}
	assert.True(t, found)

	// Non-matching label
	resp, err = s.List(context.Background(), &runtime.ListSandboxesRequest{
		Selector: map[string]string{"app": "other"},
	})
	assert.NoError(t, err)
	for _, c := range resp.Sandboxes {
		assert.NotEqual(t, sandboxID, c.ID)
	}
}

func TestDelete_NotFoundIsIdempotent(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})

	_, err := s.Delete(context.Background(), &runtime.DeleteRequest{
		ID: "sbox-nonexistent",
	})
	assert.NoError(t, err)
}

type recordingDeleteHandler struct {
	*svc.FakeRuntimeHandler
	calls     int
	sandboxID string
	err       error
}

func (h *recordingDeleteHandler) Delete(
	_ context.Context,
	sandboxID string,
) error {
	h.calls++
	h.sandboxID = sandboxID
	return h.err
}

func TestDeleteRoutesSandboxIDToRuntime(t *testing.T) {
	handler := &recordingDeleteHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler()}
	s := newTestService(t, map[string]svc.Handler{"runsc": handler})

	const id = "sbox-force-delete"
	bundleDir := filepath.Join(s.config.RootDir, "containers", id)
	assert.NoError(t, os.MkdirAll(bundleDir, 0755))
	assert.NoError(t, os.WriteFile(
		filepath.Join(bundleDir, config.SandboxSpecFile),
		[]byte(`{"ociVersion":"1.0.2","process":{"cwd":"/"},"root":{"path":"rootfs"},"linux":{"cgroupsPath":""},"annotations":{}}`),
		0600,
	))
	assert.NoError(t, s.sandboxManager.StoreMetadata(id, &runtime.SandboxMetadata{
		ID:             id,
		RuntimeHandler: "runsc",
	}))
	_, err := s.sandboxManager.Get(id)
	assert.NoError(t, err)

	_, err = s.Delete(context.Background(), &runtime.DeleteRequest{ID: id, Timeout: 30})
	assert.NoError(t, err)
	assert.Equal(t, 1, handler.calls)
	assert.Equal(t, id, handler.sandboxID)
}

type blockingDeleteHandler struct {
	*svc.FakeRuntimeHandler
	started            chan struct{}
	release            chan struct{}
	once               sync.Once
	calls              atomic.Int32
	ignoreCancellation bool
}

func (h *blockingDeleteHandler) Delete(ctx context.Context, _ string) error {
	h.calls.Add(1)
	h.once.Do(func() { close(h.started) })
	if h.ignoreCancellation {
		<-h.release
		return nil
	}
	select {
	case <-h.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func storeSandboxForDelete(t *testing.T, s *sandboxService, id string) {
	t.Helper()
	bundleDir := filepath.Join(s.config.RootDir, "containers", id)
	assert.NoError(t, os.MkdirAll(bundleDir, 0755))
	assert.NoError(t, os.WriteFile(
		filepath.Join(bundleDir, config.SandboxSpecFile),
		[]byte(`{"ociVersion":"1.0.2","process":{"cwd":"/"},"root":{"path":"rootfs"},"linux":{"cgroupsPath":""},"annotations":{}}`),
		0600,
	))
	assert.NoError(t, s.sandboxManager.StoreMetadata(id, &runtime.SandboxMetadata{
		ID:             id,
		RuntimeHandler: "runsc",
	}))
}

func TestDeleteCoalescesConcurrentRequestsAfterCallerTimeout(t *testing.T) {
	handler := &blockingDeleteHandler{
		FakeRuntimeHandler: svc.NewFakeRuntimeHandler(),
		started:            make(chan struct{}),
		release:            make(chan struct{}),
	}
	s := newTestService(t, map[string]svc.Handler{"runsc": handler})
	const id = "sbox-concurrent-delete"
	storeSandboxForDelete(t, s, id)

	firstCtx, cancelFirst := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelFirst()
	firstDone := make(chan error, 1)
	go func() {
		_, err := s.Delete(firstCtx, &runtime.DeleteRequest{ID: id})
		firstDone <- err
	}()

	select {
	case <-handler.started:
	case <-time.After(time.Second):
		t.Fatal("runtime delete did not start")
	}

	select {
	case err := <-firstDone:
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(time.Second):
		t.Fatal("first delete did not honor caller timeout")
	}

	secondDone := make(chan error, 1)
	go func() {
		_, err := s.Delete(context.Background(), &runtime.DeleteRequest{ID: id})
		secondDone <- err
	}()

	select {
	case err := <-secondDone:
		t.Fatalf("second delete returned before shared cleanup completed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	assert.Equal(t, int32(1), handler.calls.Load())

	close(handler.release)
	select {
	case err := <-secondDone:
		assert.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("second delete did not receive shared cleanup result")
	}
	assert.Equal(t, int32(1), handler.calls.Load())

	_, err := s.Delete(context.Background(), &runtime.DeleteRequest{ID: id})
	assert.NoError(t, err)
	assert.Equal(t, int32(1), handler.calls.Load())
}

func TestDeleteTimeoutRetainsMetadataAndAllowsRetry(t *testing.T) {
	handler := &blockingDeleteHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler(), started: make(chan struct{}), release: make(chan struct{})}
	s := newTestService(t, map[string]svc.Handler{"runsc": handler})
	s.runtimeDeleteTimeout = 25 * time.Millisecond
	const id = "sbox-stuck-delete"
	storeSandboxForDelete(t, s, id)
	done := make(chan error, 1)
	go func() { _, err := s.Delete(context.Background(), &runtime.DeleteRequest{ID: id}); done <- err }()
	select {
	case err := <-done:
		require.Equal(t, codes.DeadlineExceeded, status.Code(err))
	case <-time.After(time.Second):
		close(handler.release)
		t.Fatal("shared cleanup never completed after runtime timeout")
	}
	_, err := s.sandboxManager.Get(id)
	require.NoError(t, err, "failed deletion must preserve metadata/resources")

	// Only the blocked attempt needs a short timeout. The retry includes host cleanup.
	s.runtimeDeleteTimeout = 0
	close(handler.release)
	_, err = s.Delete(context.Background(), &runtime.DeleteRequest{ID: id})
	require.NoError(t, err)
	_, err = s.sandboxManager.Get(id)
	assert.ErrorIs(t, err, errord.ErrNotFound)
	assert.Equal(t, int32(2), handler.calls.Load(), "retry must not join a permanently stuck singleflight")
}

func TestDeleteBudgetRetainsWorkerUntilCleanupReturns(t *testing.T) {
	handler := &blockingDeleteHandler{
		FakeRuntimeHandler: svc.NewFakeRuntimeHandler(),
		started:            make(chan struct{}), release: make(chan struct{}),
		ignoreCancellation: true,
	}
	s := newTestService(t, map[string]svc.Handler{"runsc": handler})
	s.runtimeDeleteTimeout = 20 * time.Millisecond
	const id = "sbox-uninterruptible-delete"
	storeSandboxForDelete(t, s, id)
	t.Cleanup(func() {
		close(handler.release)
		assert.Eventually(t, func() bool {
			_, err := s.sandboxManager.Get(id)
			return errors.Is(err, errord.ErrNotFound)
		}, time.Second, time.Millisecond)
	})

	// No caller deadline: a synchronous operation that ignores its context
	// must still stop holding the RPC, without allowing duplicate cleanup.
	for range 2 {
		done := make(chan error, 1)
		go func() {
			_, err := s.Delete(context.Background(), &runtime.DeleteRequest{ID: id})
			done <- err
		}()
		select {
		case err := <-done:
			assert.ErrorIs(t, err, context.DeadlineExceeded)
		case <-time.After(time.Second):
			t.Fatal("delete did not honor its cleanup budget")
		}
		assert.Equal(t, int32(1), handler.calls.Load())
		_, err := s.sandboxManager.Get(id)
		assert.NoError(t, err, "unfinished deletion must retain metadata")
		assert.FileExists(t, filepath.Join(s.config.RootDir, "containers", id, config.SandboxMetaFile))
	}
}

func TestShutdownPreservesResourcesAfterIncompleteDelete(t *testing.T) {
	for _, ignoresCancellation := range []bool{false, true} {
		t.Run(fmt.Sprintf("ignores_cancellation=%t", ignoresCancellation), func(t *testing.T) {
			handler := &blockingDeleteHandler{
				FakeRuntimeHandler: svc.NewFakeRuntimeHandler(),
				started:            make(chan struct{}), release: make(chan struct{}),
				ignoreCancellation: ignoresCancellation,
			}
			s := newTestService(t, map[string]svc.Handler{"runsc": handler})
			s.runtimeDeleteTimeout = 20 * time.Millisecond
			const id = "sbox-shutdown-incomplete"
			storeSandboxForDelete(t, s, id)
			s.fsMgr = newFSManager(nil, s.store)
			s.fsMgr.sandboxState[id] = sandboxFSState{}
			assert.NoError(t, s.fsMgr.persistState())
			before, err := s.store.LoadRaw(config.SandboxFSStateBucket)
			assert.NoError(t, err)
			done := make(chan struct{})
			go func() { s.Shutdown(); close(done) }()
			t.Cleanup(func() {
				close(handler.release)
				if ignoresCancellation {
					assert.Eventually(t, func() bool {
						_, err := s.sandboxManager.Get(id)
						return errors.Is(err, errord.ErrNotFound)
					}, time.Second, time.Millisecond)
				}
			})
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("shutdown kept waiting for unfinished cleanup")
			}
			_, err = s.sandboxManager.Get(id)
			assert.NoError(t, err)
			s.fsMgr.mu.Lock()
			_, retained := s.fsMgr.sandboxState[id]
			s.fsMgr.mu.Unlock()
			assert.True(t, retained, "shutdown must preserve the filesystem recovery ledger")
			after, err := s.store.LoadRaw(config.SandboxFSStateBucket)
			assert.NoError(t, err)
			assert.JSONEq(t, string(before), string(after))
			assert.False(t, s.Ready())
		})
	}
}

func TestShutdownCompletesAfterSuccessfulDelete(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{"runsc": svc.NewFakeRuntimeHandler()})
	storeSandboxForDelete(t, s, "sbox-shutdown-success")
	s.fsMgr.sandboxState["unused"] = sandboxFSState{}
	s.Shutdown()
	assert.Empty(t, s.sandboxManager.List())
	assert.Empty(t, s.fsMgr.sandboxState, "successful shutdown still tears down shared resources")
	assert.False(t, s.Ready())
}

func newTestCgroupRoot(t *testing.T) string {
	t.Helper()
	const mountpoint = "/sys/fs/cgroup"
	controls, err := os.ReadFile(filepath.Join(mountpoint, "cgroup.subtree_control"))
	require.NoError(t, err)
	for _, controller := range []string{"cpu", "memory"} {
		require.Contains(t, strings.Fields(string(controls)), controller, "fixture requires pre-delegated controllers")
	}
	rootName := fmt.Sprintf("/sandboxd-cgroup-test-%d-%x", os.Getpid(), time.Now().UnixNano())
	rootPath := filepath.Join(mountpoint, rootName)
	require.NoError(t, os.Mkdir(rootPath, 0755), "fixture root must be new")
	t.Cleanup(func() {
		entries, err := os.ReadDir(rootPath)
		assert.NoError(t, err)
		for _, entry := range entries {
			if entry.IsDir() {
				assert.NoError(t, os.Remove(filepath.Join(rootPath, entry.Name())))
			}
		}
		assert.NoError(t, os.Remove(rootPath))
	})

	return rootName
}

func TestShutdownRetainsLiveCgroupLeaseIntegration(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_CGROUP_INTEGRATION") != "1" {
		t.Skip("set SANDBOXD_RUN_CGROUP_INTEGRATION=1 in an isolated cgroup v2 test environment")
	}
	rootName := newTestCgroupRoot(t)
	var manager *cgroupmanager.CgroupManager
	var child *exec.Cmd
	defer func() {
		if child != nil && child.Process != nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
		if manager != nil {
			assert.NoError(t, manager.ShutDown())
		}
	}()
	db := store.NewStoreImp(filepath.Join(t.TempDir(), "leases.db"))
	cfg := config.ResourceConfig{CgroupRootName: rootName, CgroupCacheSize: 1}
	started := time.Now()
	manager, err := cgroupmanager.NewCgroupManager(db, cfg, 1)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, idle := manager.Status()
		return len(idle) == 1
	}, time.Second, time.Millisecond)
	lease, err := manager.Allocate()
	require.NoError(t, err)
	leasePath := filepath.Join("/sys/fs/cgroup", lease)
	fd, err := os.Open(leasePath)
	require.NoError(t, err)
	child = exec.Command("sleep", "30")
	child.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(fd.Fd())}
	err = child.Start()
	_ = fd.Close()
	require.NoError(t, err)

	handler := &recordingDeleteHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler(), err: errors.New("injected runtime delete failure")}
	s := newTestService(t, map[string]svc.Handler{"runsc": handler})
	s.cgroupMgr = manager
	const id = "sbox-shutdown-live-lease"
	storeSandboxForDelete(t, s, id)
	spec := fmt.Sprintf(`{"ociVersion":"1.0.2","linux":{"cgroupsPath":%q}}`, lease)
	require.NoError(t, os.WriteFile(filepath.Join(s.config.RootDir, "containers", id, config.SandboxSpecFile), []byte(spec), 0600))
	_, err = db.LoadRaw(config.CgroupBucket)
	require.ErrorIs(t, err, errord.ErrNotFound, "fixture must precede periodic persistence")

	s.Shutdown()
	require.Less(t, time.Since(started), 4*time.Second, "periodic persistence must not mask this regression")
	data, err := db.LoadRaw(config.CgroupBucket)
	require.NoError(t, err, "incomplete shutdown must save active leases before returning")
	var saved struct {
		Items []string `json:"items"`
	}
	require.NoError(t, json.Unmarshal(data, &saved))
	require.Contains(t, saved.Items, lease)
	_, err = s.sandboxManager.Get(id)
	require.NoError(t, err)
	procs, err := os.ReadFile(filepath.Join(leasePath, "cgroup.procs"))
	require.NoError(t, err)
	require.Contains(t, strings.Fields(string(procs)), fmt.Sprint(child.Process.Pid), "retained process must remain alive")

	// Check the durable lease BEFORE stopping the old manager, whose own final
	// flush would otherwise hide a missing SaveState call in server shutdown.
	require.NoError(t, manager.ShutDown())
	manager, err = cgroupmanager.NewCgroupManager(db, cfg, 1)
	require.NoError(t, err)
	using, _ := manager.Status()
	require.Contains(t, using, lease, "restart must not recover the live lease as idle")
	procs, err = os.ReadFile(filepath.Join(leasePath, "cgroup.procs"))
	require.NoError(t, err)
	require.Contains(t, strings.Fields(string(procs)), fmt.Sprint(child.Process.Pid), "recovery must not kill the retained process")

	// Crash before the first pool save: only the acknowledged sandbox bundle
	// survives. Reconstruct its ownership before any idle-group cleanup runs.
	require.NoError(t, manager.ShutDown())
	beforeFlush := store.NewStoreImp(filepath.Join(t.TempDir(), "before-flush.db"))
	leases, err := sandbox.PublishedCgroupLeases(filepath.Join(s.config.RootDir, "containers"))
	require.NoError(t, err)
	require.Contains(t, leases, lease)
	manager, err = cgroupmanager.NewCgroupManager(beforeFlush, cfg, 1, leases...)
	require.NoError(t, err)
	using, idle := manager.Status()
	require.Contains(t, using, lease)
	require.NotContains(t, idle, lease)
	procs, err = os.ReadFile(filepath.Join(leasePath, "cgroup.procs"))
	require.NoError(t, err)
	require.Contains(t, strings.Fields(string(procs)), fmt.Sprint(child.Process.Pid))
}

type timeoutThenDeleteHandler struct {
	*svc.FakeRuntimeHandler
	calls    int
	firstErr error
}

func (h *timeoutThenDeleteHandler) Delete(ctx context.Context, _ string) error {
	h.calls++
	if h.calls == 1 {
		if h.firstErr != nil {
			return h.firstErr
		}
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func TestRuntimeDeleteTimeoutDrainsOnlyOwnedCgroupAndRetries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		firstErr error
		retry    bool
	}{
		{"attempt deadline", nil, true},
		{"runtime exit timeout", fmt.Errorf("wait for VMM exit: %w", context.DeadlineExceeded), true},
		{"read-only cleanup", &os.PathError{Op: "unlink", Path: "api.sock", Err: syscall.EROFS}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &timeoutThenDeleteHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler(), firstErr: tc.firstErr}
			s := &sandboxService{runtimeDeleteTimeout: time.Millisecond}
			lease := sandbox.OccupiedResource{Resources: map[string]string{config.ResourceNameCgroup: "/sandbox/owned"}}
			kills := 0
			err := s.deleteRuntimeBounded(t.Context(), "sbox-delete", h, lease, func(name string) error {
				require.Equal(t, "/sandbox/owned", name)
				kills++
				return nil
			})
			if tc.retry {
				require.NoError(t, err)
				require.Equal(t, 1, kills)
				require.Equal(t, 2, h.calls)
			} else {
				require.ErrorIs(t, err, syscall.EROFS)
				require.Zero(t, kills)
				require.Equal(t, 1, h.calls)
			}
		})
	}
}

func TestFailedXPUStartRetainsBundleForDeleteRetry(t *testing.T) {
	handler := &retryXPUStartDelete{fail: true}
	s := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunc: handler})
	id, err := s.sandboxManager.ReserveID("sbox-xpu-rollback")
	require.NoError(t, err)
	metadata := &runtime.SandboxMetadata{ID: id, RuntimeHandler: config.RuntimeNameRunc, Labels: map[string]string{xpuStartPendingLabel: "true"}}
	require.NoError(t, s.sandboxManager.PersistMetadata(id, metadata))
	_, err = s.sandboxManager.Get(id)
	require.Error(t, err, "an in-flight start must not be published")
	spec := filepath.Join(s.config.RootDir, "containers", id, config.SandboxSpecFile)
	require.NoError(t, os.WriteFile(spec, []byte(`{"linux":{},"annotations":{"sandbox.akernel.dev/xpu-allocation":"retained"}}`), 0600))

	s.beginACLStart(id)
	require.ErrorContains(t, s.rollbackXPUStart(id, metadata, sandbox.OccupiedResource{}, nil), "runtime still live")
	require.FileExists(t, spec, "the persisted lease must survive an incomplete rollback")
	_, err = s.sandboxManager.Get(id)
	require.NoError(t, err, "normal deletion must be able to find the failed start")
	_, err = s.sandboxManager.ReserveID(id)
	require.ErrorIs(t, err, errord.ErrAlreadyExists)

	_, retained := s.aclStartingOwners.Load(id)
	require.True(t, retained, "failed cleanup must retain the ACL owner")

	handler.fail = false
	s.reapFailedXPUStarts()
	_, retained = s.aclStartingOwners.Load(id)
	require.False(t, retained, "successful cleanup must retire the ACL owner")
	require.NoFileExists(t, spec)
	_, err = s.sandboxManager.ReserveID(id)
	require.NoError(t, err)
}

type retryXPUStartDelete struct {
	svc.FakeRuntimeHandler
	fail bool
}

func (h *retryXPUStartDelete) Delete(context.Context, string) error {
	if h.fail {
		return errors.New("runtime still live")
	}
	return nil
}

func TestStart_And_Delete(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})

	rootfsDir := filepath.Join(t.TempDir(), "rootfs")
	assert.NoError(t, os.MkdirAll(rootfsDir, 0755))

	startReq := &runtime.StartRequest{
		SandboxID: "sbox-test-start-del",
		Runtime:   "runsc",
		Rootfs: &runtime.RootfsConfig{
			Readonly: false,
			Type:     runtime.RootfsSrcType_LOCAL,
			Source:   &runtime.RootfsConfig_Path{Path: rootfsDir},
		},
		Command: []string{"/bin/sleep", "infinity"},
		Stdout:  "/tmp/stdout.log",
		Stderr:  "/tmp/stderr.log",
	}

	startResp, err := s.Start(context.Background(), startReq)
	if err != nil {
		// Start may fail in unit test env due to cgroup/resource allocation
		// but it should not panic
		t.Logf("Start failed (expected in test env): %v", err)
		return
	}
	assert.Equal(t, int32(0), startResp.Code)
	assert.NotEmpty(t, startResp.ID)

	// Delete the started sandbox
	_, err = s.Delete(context.Background(), &runtime.DeleteRequest{
		ID: startResp.ID,
	})
	assert.NoError(t, err)
}

// --- DNAT tests ---

// fakeNetworkManager records DNAT calls for verification without touching iptables.
type fakeNetworkManager struct {
	mu           sync.Mutex
	added        []dnatCall
	localAdded   []dnatCall
	removed      []dnatCall
	localRemoved []dnatCall
	failNext     bool
	failLocal    bool
}

type dnatCall struct {
	Protocol   string
	DstPort    uint16
	TargetIP   string
	TargetPort uint16
}

func (f *fakeNetworkManager) SetupSNATRules(string) error                         { return nil }
func (f *fakeNetworkManager) CleanupSNATRules(string) error                       { return nil }
func (f *fakeNetworkManager) SetupNetworkRulesForActivating(net.IP, string) error { return nil }
func (f *fakeNetworkManager) CleanupNetworkRulesForActivating(net.IP) error       { return nil }

func (f *fakeNetworkManager) SetupDNATRule(protocol string, dstPort uint16, targetIP string, targetPort uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		f.failNext = false
		return fmt.Errorf("injected error")
	}
	f.added = append(f.added, dnatCall{protocol, dstPort, targetIP, targetPort})
	return nil
}

func (f *fakeNetworkManager) CleanupDNATRule(protocol string, dstPort uint16, targetIP string, targetPort uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		f.failNext = false
		return fmt.Errorf("injected error")
	}
	f.removed = append(f.removed, dnatCall{protocol, dstPort, targetIP, targetPort})
	return nil
}

func (f *fakeNetworkManager) SetupLocalDNATRule(
	protocol string,
	dstPort uint16,
	targetIP string,
	targetPort uint16,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failLocal {
		f.failLocal = false
		return fmt.Errorf("injected local DNAT error")
	}
	if f.failNext {
		f.failNext = false
		return fmt.Errorf("injected error")
	}
	f.localAdded = append(f.localAdded, dnatCall{protocol, dstPort, targetIP, targetPort})
	return nil
}

func (f *fakeNetworkManager) CleanupLocalDNATRule(
	protocol string,
	dstPort uint16,
	targetIP string,
	targetPort uint16,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		f.failNext = false
		return fmt.Errorf("injected error")
	}
	f.localRemoved = append(f.localRemoved, dnatCall{protocol, dstPort, targetIP, targetPort})
	return nil
}

const testNetworkType = "fake-test-net"

func TestResolveNATBackend(t *testing.T) {
	tests := []struct {
		name    string
		backend string
		want    string
		wantErr bool
	}{
		{name: "default", backend: "", want: config.NatBackendIptables},
		{name: "iptables", backend: config.NatBackendIptables, want: config.NatBackendIptables},
		{name: "bpfnat", backend: config.NatBackendBpfnat, want: config.NatBackendBpfnat},
		{name: "unsupported", backend: "unregistered-backend", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveNATBackend(test.backend)
			if test.wantErr {
				assert.ErrorContains(t, err, "unsupported NAT backend")
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestValidateRuntimeFilestore(t *testing.T) {
	assert.ErrorContains(t, validateRuntimeFilestore(config.RuntimeConfig{
		RuntimeBinary:            map[string]string{config.RuntimeNameRunsc: "/usr/local/bin/runsc"},
		FilestoreOvercommitRatio: 1,
	}), "plugin.runtime.filestore_dir")
	assert.NoError(t, validateRuntimeFilestore(config.RuntimeConfig{
		RuntimeBinary:            map[string]string{config.RuntimeNameRunsc: "/usr/local/bin/runsc"},
		FilestoreDir:             "/var/lib/sandboxd/filestore",
		FilestoreOvercommitRatio: 2,
	}))
	assert.NoError(t, validateRuntimeFilestore(config.RuntimeConfig{
		RuntimeBinary:            map[string]string{config.RuntimeNameKata: "/usr/local/bin/containerd-shim-kata-v2"},
		FilestoreOvercommitRatio: 1,
	}))
	assert.ErrorContains(t, validateRuntimeFilestore(config.RuntimeConfig{
		RuntimeBinary: map[string]string{
			config.RuntimeNameFirecracker: "/usr/local/bin/firecracker",
		},
		FilestoreOvercommitRatio: 1,
	}), "plugin.runtime.filestore_dir")
	assert.NoError(t, validateRuntimeFilestore(config.RuntimeConfig{
		RuntimeBinary: map[string]string{
			config.RuntimeNameFirecracker: "/usr/local/bin/firecracker",
		},
		FilestoreDir:             "/var/lib/sandboxd/filestore",
		FilestoreOvercommitRatio: 1,
	}))
	assert.ErrorContains(t, validateRuntimeFilestore(config.RuntimeConfig{
		RuntimeBinary:            map[string]string{config.RuntimeNameRunsc: "/usr/local/bin/runsc"},
		FilestoreDir:             "/var/lib/sandboxd/filestore",
		FilestoreOvercommitRatio: 0.5,
	}), "filestore_overcommit_ratio")
}

// newDnatTestService creates a sandboxService with a fake NetworkManager registered.
func newDnatTestService(t *testing.T, fake *fakeNetworkManager) *sandboxService {
	t.Helper()
	networkmanager.Register(testNetworkType, fake)
	t.Cleanup(func() {
		delete(networkmanager.NetworkManagers, testNetworkType)
	})

	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})
	s.config.NatBackend = testNetworkType
	s.networkMgr = newNetworkManager(nil, testNetworkType, false)
	return s
}

func TestSetupDnatRules_Basic(t *testing.T) {
	fake := &fakeNetworkManager{}
	s := newDnatTestService(t, fake)

	err := s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080:80", "udp:5353:53"}, "10.0.0.2")
	assert.NoError(t, err)

	// Verify NetworkManager was called correctly
	assert.Len(t, fake.added, 2)
	assert.Empty(t, fake.localAdded)
	assert.Equal(t, dnatCall{"tcp", 8080, "10.0.0.2", 80}, fake.added[0])
	assert.Equal(t, dnatCall{"udp", 5353, "10.0.0.2", 53}, fake.added[1])

	// Verify in-memory state
	rules := s.networkMgr.rulesFor("ctr-1")
	assert.Len(t, rules, 2)
	assert.Equal(t, "tcp", rules[0].Protocol)
	assert.Equal(t, uint16(8080), rules[0].DstPort)
	assert.Equal(t, "10.0.0.2", rules[0].TargetIP)
	assert.Equal(t, uint16(80), rules[0].TargetPort)
}

func TestSetupDnatRules_LocalDNATEnabled(t *testing.T) {
	fake := &fakeNetworkManager{}
	s := newDnatTestService(t, fake)
	s.networkMgr = newNetworkManager(nil, testNetworkType, true)

	err := s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080:80"}, "10.0.0.2")
	assert.NoError(t, err)
	assert.Equal(t, []dnatCall{{"tcp", 8080, "10.0.0.2", 80}}, fake.added)
	assert.Equal(t, []dnatCall{{"tcp", 8080, "10.0.0.2", 80}}, fake.localAdded)
}

func TestSetupDnatRules_LocalDNATFailureRollsBack(t *testing.T) {
	fake := &fakeNetworkManager{failLocal: true}
	s := newDnatTestService(t, fake)
	s.networkMgr = newNetworkManager(nil, testNetworkType, true)

	err := s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080:80"}, "10.0.0.2")
	assert.ErrorContains(t, err, "failed to add local DNAT rule")
	assert.Len(t, fake.added, 1)
	assert.Len(t, fake.removed, 1)
	assert.Empty(t, s.networkMgr.rulesFor("ctr-1"))
}

func TestSetupDnatRules_EmptyPorts(t *testing.T) {
	fake := &fakeNetworkManager{}
	s := newDnatTestService(t, fake)

	err := s.networkMgr.setupDnatRules("ctr-1", nil, "10.0.0.2")
	assert.NoError(t, err)
	assert.Empty(t, fake.added)
}

func TestSetupDnatRules_InvalidFormat(t *testing.T) {
	fake := &fakeNetworkManager{}
	s := newDnatTestService(t, fake)

	err := s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080"}, "10.0.0.2")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid port format")

	err = s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:notanumber:80"}, "10.0.0.2")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid dstPort")

	err = s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080:notanumber"}, "10.0.0.2")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid targetPort")
}

func TestSetupDnatRules_NetworkManagerError(t *testing.T) {
	fake := &fakeNetworkManager{failNext: true}
	s := newDnatTestService(t, fake)

	err := s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080:80"}, "10.0.0.2")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to add DNAT rule")

	// No rules should be stored in memory
	assert.Empty(t, s.networkMgr.rulesFor("ctr-1"))
}

func TestSetupDnatRules_NoNetworkManager(t *testing.T) {
	s := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})
	s.config.NatBackend = "nonexistent-type"
	s.networkMgr = newNetworkManager(nil, "nonexistent-type", false)

	err := s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080:80"}, "10.0.0.2")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "network manager not found")
}

func TestCleanupDnatRules_Basic(t *testing.T) {
	fake := &fakeNetworkManager{}
	s := newDnatTestService(t, fake)

	// Setup first
	err := s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080:80", "udp:5353:53"}, "10.0.0.2")
	assert.NoError(t, err)

	// Cleanup
	s.networkMgr.cleanupDnatRules("ctr-1")

	assert.Len(t, fake.removed, 2)
	assert.Len(t, fake.localRemoved, 2)
	assert.Equal(t, dnatCall{"tcp", 8080, "10.0.0.2", 80}, fake.removed[0])
	assert.Equal(t, dnatCall{"udp", 5353, "10.0.0.2", 53}, fake.removed[1])

	// In-memory state should be cleared
	assert.Empty(t, s.networkMgr.rulesFor("ctr-1"))
}

func TestCleanupDnatRules_NonexistentContainer(t *testing.T) {
	fake := &fakeNetworkManager{}
	s := newDnatTestService(t, fake)

	// Should be a no-op, no panic
	s.networkMgr.cleanupDnatRules("ctr-nonexistent")
	assert.Empty(t, fake.removed)
}

func TestSetupDnatRules_MultipleContainers(t *testing.T) {
	fake := &fakeNetworkManager{}
	s := newDnatTestService(t, fake)

	err := s.networkMgr.setupDnatRules("ctr-1", []string{"tcp:8080:80"}, "10.0.0.2")
	assert.NoError(t, err)
	err = s.networkMgr.setupDnatRules("ctr-2", []string{"tcp:9090:90"}, "10.0.0.3")
	assert.NoError(t, err)

	assert.Equal(t, 2, s.networkMgr.ruleCount())

	// Cleanup one sandbox, other should remain
	s.networkMgr.cleanupDnatRules("ctr-1")
	assert.Empty(t, s.networkMgr.rulesFor("ctr-1"))
	assert.NotEmpty(t, s.networkMgr.rulesFor("ctr-2"))
}

func TestFailedXPUStartCleanupPreservesReplacement(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(fmt.Sprintf("replacement pending %t", pending), func(t *testing.T) {
			handler := &retryXPUStartDelete{}
			s := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunc: handler})
			id := "sbox-xpu-reused"
			publish := func(pending bool) *sandbox.Sandbox {
				t.Helper()
				_, err := s.sandboxManager.ReserveID(id)
				require.NoError(t, err)
				metadata := &runtime.SandboxMetadata{ID: id, RuntimeHandler: config.RuntimeNameRunc, Labels: map[string]string{}}
				if pending {
					metadata.Labels[xpuStartPendingLabel] = "true"
				}
				require.NoError(t, s.sandboxManager.PersistMetadata(id, metadata))
				spec := filepath.Join(s.config.RootDir, "containers", id, config.SandboxSpecFile)
				require.NoError(t, os.WriteFile(spec, []byte(`{"linux":{}}`), 0600))
				require.NoError(t, s.sandboxManager.TrackPersistedSandbox(id))
				current, err := s.sandboxManager.Get(id)
				require.NoError(t, err)
				return current
			}
			oldAttempt := publish(true)
			require.NoError(t, s.deleteSandbox(context.Background(), id))
			replacement := publish(pending)

			// The old pass resumes after another cleanup and successful ID reuse.
			require.NoError(t, s.deleteSandboxAttempt(context.Background(), id, oldAttempt))
			current, err := s.sandboxManager.Get(id)
			require.NoError(t, err)
			require.Same(t, replacement, current)
			_, err = s.sandboxManager.ReserveID(id)
			require.ErrorIs(t, err, errord.ErrAlreadyExists)
			require.NoError(t, s.deleteSandbox(context.Background(), id))
		})
	}
}

type imageMountLossHandler struct {
	svc.FakeRuntimeHandler
	exit       map[string]chan struct{}
	failedOnce atomic.Bool
	blockStops chan string
}

func (h *imageMountLossHandler) Wait(ctx context.Context, id string) (svc.Exit, error) {
	select {
	case <-ctx.Done():
		return svc.Exit{}, ctx.Err()
	case <-h.exit[id]:
		return svc.Exit{ExitCode: 137, ExitedAt: time.Now()}, nil
	}
}

func (h *imageMountLossHandler) StopForImageMountLoss(ctx context.Context, id string) (bool, error) {
	if h.blockStops != nil {
		h.blockStops <- id
		<-ctx.Done()
		return false, ctx.Err()
	}
	if id == "old-runsc" && h.failedOnce.CompareAndSwap(false, true) {
		return false, errors.New("transient runtime stop failure")
	}
	select {
	case <-h.exit[id]:
	default:
		close(h.exit[id])
	}
	return true, nil
}

type fixedRootMount struct {
	langrtmanager.ImageMounter
	path string
}

func (m fixedRootMount) Mount(context.Context, langrtmanager.RootfsConfig) (string, []string, *imageconfig.Process, error) {
	return m.path, nil, nil, nil
}

func TestLostNydusRootStopsOnlyCapturedAttempts(t *testing.T) {
	handlers := map[string]svc.Handler{}
	shared := &imageMountLossHandler{exit: map[string]chan struct{}{}}
	for _, name := range []string{config.RuntimeNameRunc, config.RuntimeNameRunsc, config.RuntimeNameKata} {
		handlers[name] = shared
	}
	service := newTestService(t, handlers)
	t.Cleanup(service.sandboxManager.Stop)
	for kind := range handlers {
		shared.exit["old-"+kind] = make(chan struct{})
	}
	for _, id := range []string{"other-image", "local-path", "replacement", "reused"} {
		shared.exit[id] = make(chan struct{})
	}
	publish := func(id, kind, mount string, source runtime.RootfsSrcType) {
		storeRunningSandbox(t, service, id, kind)
		sb, err := service.sandboxManager.Get(id)
		require.NoError(t, err)
		require.NoError(t, sb.Status.UpdateSync(func(s sandbox.Status) (sandbox.Status, error) {
			s.StartedAt = time.Now().Format(time.RFC3339Nano)
			s.ExitCode = -1
			return s, nil
		}))
		root, err := langrtmanager.NewRootFS(langrtmanager.RootfsConfig{SrcType: source}, fixedRootMount{path: mount}, nil)
		require.NoError(t, err)
		service.fsMgr.sandboxRootfs[id] = &langrtmanager.LanguageRuntime{RootFS: root}
		service.sandboxManager.ReceiveEvent(sandbox.Event{Type: sandbox.EventTypeCreate, MetaData: sb.Metadata})
	}
	const oldMount = "/images/shared"
	publish("old-runc", config.RuntimeNameRunc, oldMount, runtime.RootfsSrcType_IMAGE)
	publish("old-runsc", config.RuntimeNameRunsc, oldMount, runtime.RootfsSrcType_IMAGE)
	publish("old-kata", config.RuntimeNameKata, oldMount, runtime.RootfsSrcType_IMAGE)
	affectedIDs := []string{"old-runc", "old-runsc"}
	publish("other-image", config.RuntimeNameRunc, "/images/other", runtime.RootfsSrcType_IMAGE)
	publish("local-path", config.RuntimeNameRunc, oldMount, runtime.RootfsSrcType_LOCAL)

	publish("reused", config.RuntimeNameRunc, oldMount, runtime.RootfsSrcType_IMAGE)
	targets := service.nydusRootUsers(oldMount)
	require.Len(t, targets, len(affectedIDs)+1)
	// The same path is now ready again. Delayed termination must only use
	// the original snapshot, even if another sandbox is already running.
	publish("replacement", config.RuntimeNameRunsc, oldMount, runtime.RootfsSrcType_IMAGE)
	service.sandboxManager.Delete("reused")
	publish("reused", config.RuntimeNameRunc, oldMount, runtime.RootfsSrcType_IMAGE)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, target := range targets {
		require.NoError(t, service.sandboxManager.NotifyImageMountLoss(ctx, target))
	}
	for _, id := range affectedIDs {
		wait, err := service.Wait(ctx, &runtime.WaitRequest{ID: id})
		require.NoError(t, err)
		require.EqualValues(t, 137, wait.ExitCode)
		require.Equal(t, runtime.SandboxExitReason_SANDBOX_EXIT_REASON_RUNTIME_STOPPED, wait.ExitReason)
		require.Equal(t, "sandbox root image mount was disconnected", wait.Message)
		list, err := service.List(ctx, &runtime.ListSandboxesRequest{ID: id})
		require.NoError(t, err)
		require.Len(t, list.Sandboxes, 1)
		require.Equal(t, runtime.SandboxState_SANDBOX_STATE_EXITED, list.Sandboxes[0].State)
		require.Equal(t, wait.ExitReason, list.Sandboxes[0].ExitReason)
	}
	for _, id := range []string{"old-kata", "other-image", "local-path", "replacement", "reused"} {
		list, err := service.List(ctx, &runtime.ListSandboxesRequest{ID: id})
		require.NoError(t, err)
		require.Len(t, list.Sandboxes, 1)
		require.Equal(t, runtime.SandboxState_SANDBOX_STATE_RUNNING, list.Sandboxes[0].State)
	}
}

type mountLossExitOrderHandler struct {
	svc.FakeRuntimeHandler
	wait func(context.Context) (svc.Exit, error)
	stop func(context.Context) (bool, error)
}

func (h *mountLossExitOrderHandler) Wait(ctx context.Context, _ string) (svc.Exit, error) {
	return h.wait(ctx)
}

func (h *mountLossExitOrderHandler) StopForImageMountLoss(ctx context.Context, _ string) (bool, error) {
	return h.stop(ctx)
}

func TestNydusMountLossPreservesEarlierExitAndResumesPendingStop(t *testing.T) {
	for _, tc := range []struct {
		name    string
		earlier bool
		restart bool
		failed  bool
		normal  bool
		code    int
	}{
		{name: "earlier successful workload exit", earlier: true},
		{name: "earlier workload exit 137", earlier: true, code: 137},
		{name: "exit after mount-loss stop", code: 137},
		{name: "workload exit after a failed signal", failed: true, code: 137},
		{name: "normal runsc exit 137 observed late", normal: true, code: 137},
		{name: "pending stop replayed after restart", code: 137, restart: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "sbox-image-loss"
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			exited := make(chan svc.Exit, 1)
			stopAttempt := make(chan struct{}, 1)
			waitStarted := make(chan struct{}, 1)
			waitCanceled := make(chan struct{}, 1)
			var firstFailed atomic.Bool
			earlier := time.Now().Add(-time.Second)
			handler := &mountLossExitOrderHandler{
				wait: func(ctx context.Context) (svc.Exit, error) {
					waitStarted <- struct{}{}
					select {
					case result := <-exited:
						return result, nil
					case <-ctx.Done():
						waitCanceled <- struct{}{}
						return svc.Exit{}, ctx.Err()
					}
				},
				stop: func(ctx context.Context) (bool, error) {
					if tc.restart && firstFailed.CompareAndSwap(false, true) {
						stopAttempt <- struct{}{}
						return false, errors.New("simulated transient stop failure")
					}
					finished := time.Now()
					if tc.earlier {
						// The shim already recorded this exit. The monitor
						// observes it only after the stop worker runs.
						finished = earlier
					}
					exited <- svc.Exit{ExitCode: tc.code, ExitedAt: finished, ProcessExitedNormally: tc.normal}
					if tc.failed {
						return false, errors.New("signal could not be sent")
					}
					return !tc.earlier || tc.code == 137, nil
				},
			}
			runtimeName := config.RuntimeNameRunc
			if tc.normal {
				runtimeName = config.RuntimeNameRunsc
			}
			service := newTestService(t, map[string]svc.Handler{runtimeName: handler})
			t.Cleanup(service.sandboxManager.Stop)
			storeRunningSandbox(t, service, id, runtimeName)
			sb, err := service.sandboxManager.Get(id)
			require.NoError(t, err)
			require.NoError(t, sb.Status.UpdateSync(func(s sandbox.Status) (sandbox.Status, error) {
				s.StartedAt = earlier.Add(-time.Second).Format(time.RFC3339Nano)
				s.ExitCode = -1
				return s, nil
			}))
			require.NoError(t, service.sandboxManager.NotifyImageMountLoss(ctx, sb))

			if tc.restart {
				select {
				case <-waitStarted:
				case <-ctx.Done():
					t.Fatal("initial runtime Wait did not start")
				}
				select {
				case <-stopAttempt:
				case <-ctx.Done():
					t.Fatal("initial stop attempt did not reach the runtime")
				}
				require.True(t, sb.Status.Get().ImageMountStopPending)
				require.True(t, sb.Status.Get().ImageMountStopIssuedAt.IsZero())
				require.False(t, sb.Status.Get().ImageMountLost)
				service.sandboxManager.Stop()
				select {
				case <-waitCanceled:
				case <-ctx.Done():
					t.Fatal("initial runtime Wait was not canceled")
				}
				manager, err := sandbox.NewManager(service.config.RootDir, service.serviceHandler, make(chan bool, 1), nil, 1000)
				require.NoError(t, err)
				service.sandboxManager = manager
				t.Cleanup(manager.Stop)
			}

			listener := bufconn.Listen(1024 * 1024)
			server := grpc.NewServer()
			runtime.RegisterSandboxServiceServer(server, service)
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(server.Stop)
			conn, err := grpc.NewClient("passthrough:///sandboxd", grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			client := runtime.NewSandboxServiceClient(conn)

			var headers metadata.MD
			wait, err := client.Wait(ctx, &runtime.WaitRequest{ID: id}, grpc.Header(&headers))
			require.NoError(t, err)
			wantReason := runtime.SandboxExitReason_SANDBOX_EXIT_REASON_RUNTIME_STOPPED
			wantHeader := "image_mount_lost"
			if tc.earlier || tc.failed || tc.normal {
				wantReason = runtime.SandboxExitReason_SANDBOX_EXIT_REASON_EXITED
				wantHeader = "exited"
			}
			require.EqualValues(t, tc.code, wait.ExitCode)
			require.Equal(t, wantReason, wait.ExitReason)
			require.Equal(t, []string{wantHeader}, headers.Get("sandboxd-exit-reason"))
			list, err := client.List(ctx, &runtime.ListSandboxesRequest{ID: id})
			require.NoError(t, err)
			require.Len(t, list.Sandboxes, 1)
			require.Equal(t, runtime.SandboxState_SANDBOX_STATE_EXITED, list.Sandboxes[0].State)
			require.Equal(t, wait.ExitReason, list.Sandboxes[0].ExitReason)
		})
	}
}

func TestNydusStopQueueSurvivesRestart(t *testing.T) {
	const mount = "/images/shared"
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	old := &imageMountLossHandler{
		exit:       make(map[string]chan struct{}),
		blockStops: make(chan string, 5),
	}
	recovered := &imageMountLossHandler{exit: make(map[string]chan struct{})}
	ids := make([]string, 5)
	for i := range ids {
		ids[i] = fmt.Sprintf("sbox-mount-loss-%d", i)
		old.exit[ids[i]] = make(chan struct{})
		recovered.exit[ids[i]] = make(chan struct{})
	}
	service := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunc: old})
	t.Cleanup(service.sandboxManager.Stop)
	for _, id := range ids {
		storeRunningSandbox(t, service, id, config.RuntimeNameRunc)
		root, err := langrtmanager.NewRootFS(langrtmanager.RootfsConfig{SrcType: runtime.RootfsSrcType_IMAGE}, fixedRootMount{path: mount}, nil)
		require.NoError(t, err)
		service.fsMgr.sandboxRootfs[id] = &langrtmanager.LanguageRuntime{RootFS: root}
	}

	require.NoError(t, service.handleNydusRootLoss(ctx, mount))
	for range 4 {
		select {
		case <-old.blockStops:
		case <-ctx.Done():
			t.Fatal("the stop slots did not fill")
		}
	}
	require.Empty(t, old.blockStops)
	for _, id := range ids {
		sb, err := service.sandboxManager.Get(id)
		require.NoError(t, err)
		status, err := sandbox.LoadStatus(sb.PATH)
		require.NoError(t, err)
		require.True(t, status.Get().ImageMountStopPending, "stop intent for %s is missing from disk", id)
	}
	service.sandboxManager.Stop()

	handlers := cmap.New[svc.Handler]()
	handlers.Set(config.RuntimeNameRunc, recovered)
	reloaded, err := sandbox.NewManager(service.config.RootDir, handlers, make(chan bool, 1), nil, 1000)
	require.NoError(t, err)
	t.Cleanup(reloaded.Stop)
	service.sandboxManager = reloaded
	for _, id := range ids {
		wait, err := service.Wait(ctx, &runtime.WaitRequest{ID: id})
		require.NoError(t, err)
		require.EqualValues(t, 137, wait.ExitCode)
		require.Equal(t, runtime.SandboxExitReason_SANDBOX_EXIT_REASON_RUNTIME_STOPPED, wait.ExitReason)
		require.Equal(t, "sandbox root image mount was disconnected", wait.Message)
	}
}
