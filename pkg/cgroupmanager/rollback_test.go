// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestV2RollbackOnlyOriginalLeaf(t *testing.T) {
	for _, change := range []string{"unchanged", "child", "busy-child", "busy-transient", "rename", "replacement", "parent"} {
		t.Run(change, func(t *testing.T) {
			mount := t.TempDir()
			root := filepath.Join(mount, "sandbox")
			require.NoError(t, os.Mkdir(root, 0755))
			info, err := os.Stat(root)
			require.NoError(t, err)
			o := &cgroupV2{mountpoint: mount, prepared: info}
			attempts := 0
			if change == "busy-child" || change == "busy-transient" {
				o.unlinkat = func(fd int, base string, flags int) error {
					attempts++
					if attempts == 1 {
						return unix.EBUSY
					}
					return unix.Unlinkat(fd, base, flags)
				}
			}
			c, err := recoverCgroupManager(store.NewMockStore(), config.ResourceConfig{}, 1, "/sandbox", 0, o, nil)
			require.NoError(t, err)
			defer c.ShutDown()
			id, err := c.generator.Next()
			require.NoError(t, err)
			owned, err := o.createFresh("/sandbox", id, 0)
			require.True(t, owned)
			require.Error(t, err) // missing controls after exclusive mkdir
			leaf := filepath.Join(mount, id)
			switch change {
			case "child", "busy-child":
				require.NoError(t, os.Mkdir(filepath.Join(leaf, "unexpected"), 0755))
			case "rename", "replacement":
				require.NoError(t, os.Rename(leaf, leaf+".old"))
				if change == "replacement" {
					require.NoError(t, os.Mkdir(leaf, 0755))
				}
			case "parent":
				require.NoError(t, os.Rename(root, root+".old"))
				require.NoError(t, os.Mkdir(root, 0755))
				// Preserve the original leaf inode to isolate the parent check.
				require.NoError(t, os.Rename(filepath.Join(root+".old", filepath.Base(id)), leaf))
			}
			c.mu.Lock()
			c.gcPending++
			c.mu.Unlock()
			c.enqueueGC(id, true, false)
			err = c.ShutDown()
			switch change {
			case "busy-child":
				require.Equal(t, 1, attempts)
				require.ErrorIs(t, err, unix.EBUSY)
			case "busy-transient":
				require.Equal(t, 2, attempts)
			}
			if change == "unchanged" || change == "busy-transient" {
				require.NoError(t, err)
				require.NoDirExists(t, leaf)
				require.Zero(t, c.gcPending)
				require.Zero(t, c.generator.Len())
				return
			}
			require.ErrorIs(t, err, errOwnership)
			require.Equal(t, 1, c.gcPending)
			require.False(t, c.generator.Reserve(id))
			if change == "rename" || change == "replacement" {
				require.DirExists(t, leaf+".old")
			}
			if change != "rename" {
				require.DirExists(t, leaf)
			}
			if change == "child" || change == "busy-child" {
				require.DirExists(t, filepath.Join(leaf, "unexpected"))
			}
		})
	}
}

func TestV2RecoveryQuarantinesUnexpectedDescendant(t *testing.T) {
	mount := t.TempDir()
	const id = "/sandbox/unknown"
	leaf := filepath.Join(mount, id)
	require.NoError(t, os.MkdirAll(filepath.Join(leaf, "child"), 0755))
	writeTestFile(t, filepath.Join(leaf, "cgroup.events"), "populated 0\n")
	o := &cgroupV2{mountpoint: mount}
	require.ErrorContains(t, o.verifyEmpty(id), "unexpected child")
	c, err := recoverCgroupManager(store.NewMockStore(), config.ResourceConfig{}, 1, "/sandbox", 0, o, nil)
	require.NoError(t, err)
	require.NoError(t, c.ShutDown())
	lease, ok := c.usingID.Get(id)
	require.True(t, ok)
	require.Empty(t, lease.OwnerID)
	require.DirExists(t, filepath.Join(leaf, "child"))
}
