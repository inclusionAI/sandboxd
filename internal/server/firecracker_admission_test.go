// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/firecracker"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestFirecrackerRestoreDecode(t *testing.T) {
	const header = "[plugin.resource]\n"
	defaults := config.DefaultConfig()
	require.Zero(t, defaults.FirecrackerRestoreConcurrency)
	require.Equal(t, "legacy", defaults.FirecrackerRestoreMemoryMode)
	for _, mode := range []string{"", "legacy", "private_file"} {
		for _, slots := range []int{-1, 0, 1, 8, 16, 129, 1024} {
			doc := header
			if mode != "" {
				doc += fmt.Sprintf("firecracker_restore_memory_mode = %q\n", mode)
			}
			for _, input := range []string{doc, doc + fmt.Sprintf("firecracker_restore_concurrency = %d", slots)} {
				cfg, err := decodeSandboxConfig([]byte(input))
				require.NoError(t, err, input)
				want := mode
				if want == "" {
					want = "legacy"
				}
				require.Equal(t, want, cfg.FirecrackerRestoreMemoryMode)
				if input == doc {
					require.Zero(t, cfg.FirecrackerRestoreConcurrency)
				} else {
					require.Equal(t, slots, cfg.FirecrackerRestoreConcurrency)
				}
			}
		}
	}
	for _, line := range []string{`memory_mode=""`, `memory_mode="auto"`, `memory_mode="PRIVATE_FILE"`, `memory_mode=0`, `concurrency=-2`, `concurrency=1025`, `concurrency="auto"`} {
		_, err := decodeSandboxConfig([]byte(header + "firecracker_restore_" + line))
		require.Error(t, err, line)
	}
}

// Freeze the queue with a held permit. Wait establishes that the old RPC
// is blocked in admission, without scheduling sleeps or deadline expiry.
func TestFirecrackerQueuedCheckpointGeneration(t *testing.T) {
	for _, reason := range []string{"archive", ""} {
		t.Run(fmt.Sprintf("private=%t", reason == ""), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const id = "sbox-reused"
				ctx := t.Context()
				handler := newCheckpointTestHandler()
				h := newTestService(t, map[string]svc.Handler{config.RuntimeNameFirecracker: handler})
				h.config.FirecrackerRestoreConcurrency = -1
				h.config.FirecrackerRestoreMemoryMode = config.FirecrackerRestorePrivateFile
				reserve := func() {
					_, err := h.sandboxManager.ReserveID(id)
					require.NoError(t, err)
				}
				publish := func() {
					storeRunningSandbox(t, h, id, config.RuntimeNameFirecracker)
					require.NoError(t, os.WriteFile(filepath.Join(h.config.RootDir, "containers", id, config.SandboxSpecFile), []byte(`{"linux":{}}`), 0600))
				}
				reserve()
				publish()
				old, err := h.sandboxManager.Get(id)
				require.NoError(t, err)
				require.NoError(t, h.sandboxManager.TrackPersistedSandbox(id))
				refreshed, err := h.sandboxManager.Get(id)
				require.NoError(t, err)
				require.Equal(t, old.Generation(), refreshed.Generation())
				unblock, err := h.acquireFirecrackerCheckpointMemorySlot(ctx)
				require.NoError(t, err)
				directory := filepath.Join(t.TempDir(), "old-output")
				capture := make(chan error, 1)
				go func() {
					_, err := h.Checkpoint(ctx, &runtime.CheckpointRequest{ID: id, TimeoutSeconds: 60, CheckpointDir: directory})
					capture <- err
				}()
				synctest.Wait()
				require.Contains(t, h.checkpointing, id)
				require.NoError(t, h.deleteSandbox(ctx, id))
				reserve()
				cfg := svc.StartConfig{ID: id, CgroupPath: "/new", Resources: &runtime.LinuxSandboxResources{MemoryLimitInBytes: 1 << 30}}
				ready := make(chan struct{})
				result := make(chan error, 1)
				var reserved int64
				var stats firecrackerRestoreStats
				budget := firecrackerMemory{
					readLimit: func(path string) (int64, error) {
						if path != "/new" {
							return 0, errors.New("wrong cgroup")
						}
						return 1 << 30, nil
					},
					prepare: func(path string, _ *runtime.LinuxSandboxResources) error {
						if path != "/new" || reason == "" {
							return errors.New("unexpected cgroup update")
						}
						return nil
					},
					reserve: func(_ string, n int64) (func(), bool) { reserved += n; return func() { reserved -= n }, true },
				}
				go func() {
					result <- h.admitFirecrackerRestore(ctx, cfg, handler, &stats, budget, func(admit func(string, func() error) error) error {
						close(ready)
						return admit(reason, func() error { return handler.Restore(ctx, cfg) })
					})
				}()
				<-ready
				synctest.Wait()
				if reason != "" {
					require.Equal(t, "checkpoint_slot", stats.stage)
					unblock()
				}
				require.NoError(t, <-result)
				publish()
				if reason == "" {
					unblock()
				}
				require.Equal(t, codes.FailedPrecondition, status.Code(<-capture))
				fresh, err := h.sandboxManager.Get(id)
				require.NoError(t, err)
				require.NotEqual(t, old.Generation(), fresh.Generation())
				require.NoError(t, h.deleteSandboxAttempt(ctx, id, old))
				require.Equal(t, 1, handler.deleteCalls)
				require.Len(t, handler.restores, 1)
				require.Empty(t, handler.checkpoints)
				require.NoDirExists(t, directory)
				require.Equal(t, reason == "", stats.privateFile)
				require.Zero(t, reserved)
				require.Empty(t, h.checkpointing)
				require.Empty(t, h.firecrackerCheckpointMemorySlot)
				require.Empty(t, h.firecrackerRestoreMemorySlot)
			})
		})
	}
}

func TestFirecrackerRestoreAdmissionCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &sandboxService{}
		h.config.FirecrackerRestoreConcurrency = -1
		h.config.FirecrackerRestoreMemoryMode = config.FirecrackerRestorePrivateFile
		fc := &firecracker.Handler{}
		cfg := svc.StartConfig{ID: "sbox-budget", CheckpointDir: t.TempDir(), CgroupPath: "/owned", Resources: &runtime.LinuxSandboxResources{MemoryLimitInBytes: 1 << 30}}
		require.NoError(t, os.WriteFile(filepath.Join(cfg.CheckpointDir, "checkpoint.img"), []byte("archive"), 0600))
		held, err := h.acquireFirecrackerCheckpointMemorySlot(t.Context())
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		var stats firecrackerRestoreStats
		go func() {
			done <- h.withFirecrackerRestoreMemory(ctx, config.RuntimeNameFirecracker, cfg, fc, fc, &stats, cgroupmanager.Lease{})
		}()
		synctest.Wait()
		require.Equal(t, "checkpoint_slot", stats.stage)
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.Empty(t, h.firecrackerRestoreMemorySlot)
		held()
		for _, scenario := range []string{"no_capacity", "cancel_reserved", "prepare_failed", "cancel_prepared", "runtime_failed", "ok"} {
			ctx, cancel := context.WithCancel(t.Context())
			var charge int64
			var called bool
			mem := firecrackerMemory{
				readLimit: func(string) (int64, error) { return 1088 << 20, nil },
				reserve: func(_ string, n int64) (func(), bool) {
					require.Equal(t, int64(1632<<20), n)
					if scenario == "no_capacity" {
						return nil, false
					}
					charge = n
					if scenario == "cancel_reserved" {
						cancel()
					}
					return func() { charge -= n }, true
				},
				prepare: func(_ string, r *runtime.LinuxSandboxResources) error {
					require.Equal(t, int64(2720<<20), r.MemoryLimitInBytes)
					if scenario == "prepare_failed" {
						return errors.New("partial update")
					}
					if scenario == "cancel_prepared" {
						cancel()
					}
					return nil
				},
			}
			stats = firecrackerRestoreStats{}
			err := h.admitFirecrackerRestore(ctx, cfg, fc, &stats, mem, func(admit func(string, func() error) error) error {
				return fc.RestoreWithMemoryAdmission(ctx, cfg, func(reason string, _ func() error) error {
					return admit(reason, func() error {
						called = true
						if scenario == "runtime_failed" {
							return errors.New("load failed")
						}
						return nil
					})
				})
			})
			cancel()
			if scenario == "ok" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			if scenario == "no_capacity" {
				require.ErrorContains(t, err, "insufficient node memory for Firecracker restore")
			}
			require.Equal(t, scenario == "ok" || scenario == "runtime_failed", called)
			require.Zero(t, charge)
			require.Empty(t, h.firecrackerCheckpointMemorySlot)
			require.Empty(t, h.firecrackerRestoreMemorySlot)
		}
	})
}

func TestFirecrackerCheckpointDirectoryReservation(t *testing.T) {
	// The fake runtime owns no VMM or cgroup. Keep real slot and directory admission.
	previous := needsCheckpointMemoryAdmission
	defer func() { needsCheckpointMemoryAdmission = previous }()
	needsCheckpointMemoryAdmission = func(string) bool { return false }
	for _, name := range []string{config.RuntimeNameFirecracker, config.RuntimeNameFirecrackerPVM} {
		for _, canceled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/canceled=%t", name, canceled), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					handler := newCheckpointTestHandler()
					h := newTestService(t, map[string]svc.Handler{name: handler})
					for _, id := range []string{"sbox-first", "sbox-second"} {
						storeRunningSandbox(t, h, id, name)
						require.NoError(t, os.WriteFile(filepath.Join(h.config.RootDir, "containers", id, config.SandboxSpecFile), []byte(`{"linux":{}}`), 0600))
					}
					dir := filepath.Join(t.TempDir(), "out")
					file := filepath.Join(dir, "memory")
					started, release := make(chan struct{}), make(chan struct{})
					handler.checkpointFn = func(ctx context.Context, cfg svc.CheckpointConfig) error {
						if cfg.ID == "sbox-first" {
							close(started)
							<-release
						}
						if err := os.WriteFile(filepath.Join(cfg.Directory, "memory"), []byte(cfg.ID), 0600); err != nil {
							return err
						}
						return ctx.Err()
					}
					checkpoint := func(ctx context.Context, id, path string) error {
						_, err := h.Checkpoint(ctx, &runtime.CheckpointRequest{ID: id, CheckpointDir: path, TimeoutSeconds: 60, LeaveRunning: true})
						return err
					}
					for _, bad := range []string{"", "/", "relative", dir + "/../out", dir + "/"} {
						require.Equal(t, codes.InvalidArgument, status.Code(checkpoint(t.Context(), "sbox-second", bad)), bad)
					}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					done := make(chan error, 1)
					go func() { done <- checkpoint(ctx, "sbox-first", dir) }()
					select {
					case <-started:
					case err := <-done:
						t.Fatalf("capture did not start: %v", err)
					}
					if canceled {
						cancel()
						require.Equal(t, codes.Canceled, status.Code(<-done))
					}
					for _, other := range []string{dir, filepath.Dir(dir), filepath.Join(dir, "nested")} {
						err := checkpoint(t.Context(), "sbox-second", other)
						require.Equal(t, codes.FailedPrecondition, status.Code(err))
						require.ErrorContains(t, err, "overlaps")
					}
					close(release)
					synctest.Wait()
					require.Empty(t, h.checkpointing)
					want := "sbox-first"
					if canceled {
						require.NoDirExists(t, dir)
						want = "sbox-second"
						require.NoError(t, checkpoint(t.Context(), want, dir))
					} else {
						require.NoError(t, <-done)
						require.Len(t, handler.checkpoints, 1)
					}
					got, err := os.ReadFile(file)
					require.NoError(t, err)
					require.Equal(t, want, string(got))
				})
			})
		}
	}
}

func TestFirecrackerRestoreRejectsOverlappingTarget(t *testing.T) {
	for _, name := range []string{config.RuntimeNameFirecracker, config.RuntimeNameFirecrackerPVM} {
		handler := newCheckpointTestHandler()
		h := newTestService(t, map[string]svc.Handler{name: handler})
		const id = "sbox-target"
		target := filepath.Join(h.config.RootDir, "containers", id)
		for _, dir := range []string{target, filepath.Dir(target), filepath.Join(target, "input")} {
			require.NoError(t, os.MkdirAll(dir, 0700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "memory"), []byte("image"), 0600))
			_, err := h.Start(t.Context(), &runtime.StartRequest{
				Runtime: name, SandboxID: id, Rootfs: &runtime.RootfsConfig{},
				CheckpointInfo: &runtime.CheckpointInfo{CheckpointDir: dir},
			})
			require.Equal(t, codes.InvalidArgument, status.Code(err), err)
			require.ErrorContains(t, err, "must not overlap")
		}
		require.NoError(t, h.validateRestoreTarget(id, t.TempDir()))
		require.Empty(t, handler.restores)
	}
}
