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

package cgroupmanager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/cgroups/v3"
	cg "github.com/containerd/cgroups/v3/cgroup1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
)

func TestV1DeleteSubsystemsCoMountedControllers(t *testing.T) {
	root := t.TempDir()
	name := "/sandbox/lease"
	shared := filepath.Join(root, "net_cls,net_prio")
	require.NoError(t, os.MkdirAll(filepath.Join(shared, name), 0755))
	for _, alias := range []string{"net_cls", "net_prio"} {
		require.NoError(t, os.Symlink(shared, filepath.Join(root, alias)))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(root, "memory", name), 0755))
	subsystems := []cg.Subsystem{
		cg.NewNetCls(root), cg.NewNetPrio(root), cg.NewMemory(root), cg.NewPids(root),
	}
	got, err := v1DeleteSubsystems(name, subsystems)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, cg.NetCLS, got[0].Name())
	require.Equal(t, cg.Memory, got[1].Name())
	// Simulate the first controller removal. The remaining memory controller
	// must still be reachable, and a retry must skip both missing aliases.
	require.NoError(t, os.Remove(filepath.Join(shared, name)))
	got, err = v1DeleteSubsystems(name, subsystems)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, cg.Memory, got[0].Name())
}

func TestV1DeleteSubsystemsKeepsSeparateHierarchies(t *testing.T) {
	root := t.TempDir()
	name := "/sandbox/lease"
	for _, controller := range []string{"net_cls", "net_prio"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, controller, name), 0755))
	}
	got, err := v1DeleteSubsystems(name, []cg.Subsystem{cg.NewNetCls(root), cg.NewNetPrio(root)})
	require.NoError(t, err)
	require.Len(t, got, 2)
}

func TestV1DeleteSubsystemsRejectsInvalidControllerPath(t *testing.T) {
	root := t.TempDir()
	name := "/sandbox/lease"
	path := filepath.Join(root, "pids", name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	require.NoError(t, os.WriteFile(path, nil, 0600))
	_, err := v1DeleteSubsystems(name, []cg.Subsystem{cg.NewPids(root)})
	require.ErrorContains(t, err, "not a directory")
}

type v1InventoryBackend struct {
	poolBackend
	detected cgroups.CGMode
	subs     []cg.Subsystem
}

func (o *v1InventoryBackend) mode() cgroups.CGMode { return o.detected }
func (o *v1InventoryBackend) list(root string) ([]string, error) {
	return listV1Children(root, o.subs)
}
func (o *v1InventoryBackend) verifyHierarchy(name string) error {
	return verifyV1Child(name, o.subs, false)
}
func (o *v1InventoryBackend) verifyEmpty(name string) error {
	return verifyV1Child(name, o.subs, true)
}

func TestV1InventoryPartialAndCoMounted(t *testing.T) {
	root := t.TempDir()
	shared := filepath.Join(root, "net_cls,net_prio")
	for _, alias := range []string{"net_cls", "net_prio"} {
		require.NoError(t, os.Symlink(shared, filepath.Join(root, alias)))
	}
	subs := []cg.Subsystem{cg.NewPids(root), cg.NewNetCls(root), cg.NewNetPrio(root), cg.NewMemory(root)}
	add := func(layer, name string) {
		dir := filepath.Join(root, layer, "sandbox", name)
		require.NoError(t, os.MkdirAll(dir, 0755))
		writeTestFile(t, filepath.Join(dir, "tasks"), "")
	}
	add("pids", "partial")
	names, err := listV1Children("/sandbox", subs)
	require.NoError(t, err)
	require.Equal(t, []string{"/sandbox/partial"}, names)
	add("net_cls,net_prio", "remaining")
	for _, layer := range []string{"net_cls,net_prio", "pids", "memory"} {
		add(layer, "complete")
	}
	names, err = listV1Children("/sandbox", subs)
	require.NoError(t, err)
	require.Equal(t, []string{"/sandbox/complete", "/sandbox/partial", "/sandbox/remaining"}, names)
	for _, mode := range []cgroups.CGMode{cgroups.Legacy, cgroups.Hybrid} {
		o := &v1InventoryBackend{detected: mode, subs: subs}
		published := []PublishedLease{{Path: "/sandbox/remaining", Lease: Lease{OwnerID: "old"}}}
		c, err := recoverCgroupManager(store.NewMockStore(), config.ResourceConfig{CgroupCacheSize: 1}, 3, "/sandbox", 0, o, published)
		require.NoError(t, err)
		require.NoError(t, c.ShutDown())
		using, idle := c.Status()
		require.Equal(t, []string{"/sandbox/complete"}, idle)
		require.ElementsMatch(t, []string{"/sandbox/partial", "/sandbox/remaining"}, using)
		for _, id := range using {
			lease, _ := c.usingID.Get(id)
			require.Empty(t, lease.OwnerID)
		}
		require.Equal(t, 3, c.total)
		require.Zero(t, o.deleted.Load())
	}
}
