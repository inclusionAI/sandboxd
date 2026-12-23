// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

func TestCgroupLeaseProvenance(t *testing.T) {
	const id, path = "sbox-a", "/sandbox/shared"
	for _, pending := range []bool{false, true} {
		for _, label := range []string{"7", "", "user-label"} {
			t.Run(fmt.Sprintf("pending=%t/label=%q", pending, label), func(t *testing.T) {
				m := &Manager{root: t.TempDir(), sandboxes: cmap.New[*Sandbox]()}
				meta := &runtime.SandboxMetadata{ID: id, Labels: map[string]string{}}
				if label != "" {
					meta.Labels[CgroupLeaseLabel] = label
				}
				// Old Start copied user labels verbatim, then overwrote only resource
				// keys in OCI and in server-owned preliminary XPU metadata.
				r := OccupiedResource{ID: id, Resources: map[string]string{config.ResourceNameCgroup: path}}
				publish := func() {
					labels := maps.Clone(meta.Labels)
					maps.Copy(labels, r.ToLabels())
					if pending {
						labels[XPUStartPendingLabel] = "true"
						meta.Labels = labels
					} else {
						data, err := json.Marshal(map[string]any{"linux": map[string]string{"cgroupsPath": path}, "annotations": labels})
						require.NoError(t, err)
						require.NoError(t, os.WriteFile(filepath.Join(m.root, id, config.SandboxSpecFile), data, 0600))
					}
					require.NoError(t, m.PersistMetadata(id, meta))
					m.sandboxes.Set(id, &Sandbox{Metadata: meta})
				}
				require.NoError(t, os.Mkdir(filepath.Join(m.root, id), 0755))
				publish()
				check := func(serial uint64) {
					want := cgroupmanager.Lease{OwnerID: id, Serial: serial}
					leases, _, err := PublishedLeases(m.root)
					require.NoError(t, err)
					require.Equal(t, []cgroupmanager.PublishedLease{{Path: path, Lease: want}}, leases)
					got, err := m.CollectResourceByID(id)
					require.NoError(t, err)
					require.Equal(t, want, got.CgroupLease)
					require.Equal(t, path, got.Resources[config.ResourceNameCgroup])
				}
				check(0)
				meta.Labels = map[string]string{}
				r.CgroupLease = cgroupmanager.Lease{OwnerID: id, Serial: 12}
				require.NoError(t, m.PersistCgroupLease(r))
				publish()
				check(12)
				for _, mismatch := range []cgroupLeaseRecord{
					{Version: 2, PublishedLease: cgroupmanager.PublishedLease{Path: path, Lease: r.CgroupLease}},
					{Version: 1, PublishedLease: cgroupmanager.PublishedLease{Path: "/sandbox/wrong", Lease: r.CgroupLease}},
					{Version: 1, PublishedLease: cgroupmanager.PublishedLease{Path: path, Lease: cgroupmanager.Lease{OwnerID: "sbox-b", Serial: 12}}},
					{Version: 1, PublishedLease: cgroupmanager.PublishedLease{Path: path, Lease: cgroupmanager.Lease{OwnerID: id, Serial: 13}}},
				} {
					data, err := json.Marshal(mismatch)
					require.NoError(t, err)
					require.NoError(t, os.WriteFile(filepath.Join(m.root, id, cgroupLeaseFile), data, 0600))
					_, _, err = PublishedLeases(m.root)
					require.ErrorContains(t, err, "disagrees")
					_, err = m.CollectResourceByID(id)
					require.ErrorContains(t, err, "disagrees")
				}
			})
		}
	}
}

func TestInterruptedPrivateLeaseTwoRestarts(t *testing.T) {
	const id = "sbox-before-meta"
	m := &Manager{root: t.TempDir()}
	r := OccupiedResource{ID: id, CgroupLease: cgroupmanager.Lease{OwnerID: id, Serial: 17}, Resources: map[string]string{config.ResourceNameCgroup: "/sandbox/a"}}
	require.NoError(t, m.PersistCgroupLease(r))
	for _, withSpec := range []bool{false, true} {
		if withSpec {
			data, err := json.Marshal(map[string]any{"linux": map[string]string{"cgroupsPath": "/sandbox/a"}, "annotations": r.ToLabels()})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(m.root, id, config.SandboxSpecFile), data, 0600))
		}
		for i := 0; i < 2; i++ {
			t.Logf("restart=%d config=%t", i+1, withSpec)
			leases, _, err := PublishedLeases(m.root)
			require.NoError(t, err)
			require.Equal(t, []cgroupmanager.PublishedLease{{Path: "/sandbox/a", Lease: cgroupmanager.Lease{Serial: 17}}}, leases)
		}
	}
}
