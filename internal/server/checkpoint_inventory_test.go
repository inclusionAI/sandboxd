// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func TestReservedTreeInventory(t *testing.T) {
	const receiptAttempt = "ea86f962-13e5-402a-9ad2-d8484a7f2131"
	for _, mode := range []string{"success", "legacy", "disabled", "wrong-root", "no-attempt", "duplicate-attempt", "duplicate-root", "invalid-attempt", "oversize", "replaced", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			const id = "online-inventory"
			h := &retainedStopTestHandler{checkpointTestHandler: newCheckpointTestHandler()}
			s := newTestService(t, map[string]svc.Handler{"runsc": h})
			s.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = mode != "disabled"
			storeRunningSandbox(t, s, id, "runsc")
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, 0700))
			info, err := os.Lstat(dir)
			require.NoError(t, err)
			st := info.Sys().(*syscall.Stat_t)
			md := metadata.Pairs("x-checkpoint-retention", "execution-v2", "x-checkpoint-attempt-v1", receiptAttempt, "x-checkpoint-inventory-v1", fmt.Sprintf("%d:%d", st.Dev, st.Ino))
			switch mode {
			case "legacy":
				md.Delete("x-checkpoint-inventory-v1")
			case "no-attempt":
				md.Delete("x-checkpoint-attempt-v1")
			case "duplicate-attempt":
				md.Append("x-checkpoint-attempt-v1", receiptAttempt)
			case "duplicate-root":
				md.Append("x-checkpoint-inventory-v1", md.Get("x-checkpoint-inventory-v1")[0])
			case "invalid-attempt":
				md.Set("x-checkpoint-attempt-v1", "invalid")
			case "wrong-root":
				md.Set("x-checkpoint-inventory-v1", "1:0")
			}
			ctx := metadata.NewIncomingContext(t.Context(), md)
			declaration := []byte(`{"binding":{"Generation":"g1"}}`)
			if mode == "oversize" {
				declaration = make([]byte, 65537)
			}
			h.checkpointFn = func(_ context.Context, cfg svc.CheckpointConfig) error {
				if mode == "replaced" {
					require.NoError(t, os.Rename(dir, dir+"-previous"))
					t.Cleanup(func() { require.NoError(t, os.Remove(dir+"-previous")) })
					require.NoError(t, os.Mkdir(dir, 0700))
				}
				require.NoError(t, os.WriteFile(filepath.Join(dir, "checkpoint-dependencies.json"), declaration, 0600))
				require.NoError(t, os.Mkdir(filepath.Join(dir, "runsc"), 0700))
				if mode == "symlink" {
					return os.Symlink("..", filepath.Join(dir, "runsc", "bad"))
				}
				return os.WriteFile(filepath.Join(dir, "runsc", "state"), []byte("abc"), 0600)
			}
			reply, err := s.Checkpoint(ctx, &runtime.CheckpointRequest{ID: id, CheckpointDir: dir, TimeoutSeconds: 2, LeaveRunning: true})
			if mode == "symlink" || mode == "replaced" {
				require.Error(t, err)
				require.Nil(t, reply)
				return
			}
			require.NoError(t, err)
			inv := reply.InventoryV1
			if mode != "success" {
				require.Nil(t, inv)
				return
			}
			require.NotNil(t, inv)
			require.True(t, inv.TreeSynced)
			require.Equal(t, receiptAttempt, inv.Attempt)
			require.Equal(t, id, inv.Execution)
			require.Equal(t, filepath.Base(dir), inv.Output)
			require.Equal(t, uint64(st.Dev), inv.Device)
			digest := sha256.Sum256(declaration)
			require.Equal(t, digest[:], inv.DependenciesSha256)
			require.Equal(t, uint64(len(declaration)+3), inv.SizeBytes)
			require.Equal(t, uint32(4), inv.EntryCount)
			require.Len(t, inv.Entries, 4)
			for i, name := range []string{"", "checkpoint-dependencies.json", "runsc", "runsc/state"} {
				e := inv.Entries[i]
				require.Equal(t, name, e.Path)
				require.Equal(t, i == 0 || i == 2, e.Directory)
				require.NotZero(t, e.Inode)
			}
		})
	}
}

// The declaration is read before the last member. A matching digest alone
// must not make a failed or interrupted walk eligible for handoff.
func TestInventoryRequiresCompleteSync(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(root, svc.CheckpointDependenciesFile), []byte("declaration"), 0600))
	require.NoError(t, os.Symlink(".", filepath.Join(root, "z-invalid")))
	info, err := os.Lstat(root)
	require.NoError(t, err)
	st := info.Sys().(*syscall.Stat_t)
	b := &inventoryBuilder{root: root, initial: info, result: &runtime.CheckpointInventoryV1{Device: uint64(st.Dev)}}
	require.Error(t, syncCheckpointOutput(t.Context(), root, b))
	require.NotNil(t, b.result)
	require.Len(t, b.result.DependenciesSha256, sha256.Size)
	require.Nil(t, b.complete())
}

func TestInventoryEntryLimitDiscardsEntireList(t *testing.T) {
	root := t.TempDir()
	info, err := os.Lstat(root)
	require.NoError(t, err)
	st := info.Sys().(*syscall.Stat_t)
	b := &inventoryBuilder{root: root, initial: info, result: &runtime.CheckpointInventoryV1{Device: uint64(st.Dev)}}
	b.add(root, info)
	for i := 1; i < 512; i++ {
		b.add(filepath.Join(root, fmt.Sprint(i)), info)
	}
	require.NotNil(t, b.result)
	require.Len(t, b.result.Entries, 512)
	b.add(filepath.Join(root, "overflow"), info)
	require.Nil(t, b.result)
	b.add(filepath.Join(root, "later"), info)
	require.Nil(t, b.complete())
}
