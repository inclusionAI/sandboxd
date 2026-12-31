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
	for _, mode := range []string{"success", "legacy", "disabled", "wrong-root", "no-attempt", "duplicate-attempt", "invalid-attempt", "oversize", "replaced", "symlink"} {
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
