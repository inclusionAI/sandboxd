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

//go:build linux

package runsc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Run in an isolated network namespace with a private TAP and a reflink-capable
// XFS scratch directory. The production client uses its normal create,
// checkpoint, and indexed restore paths; each role has a separate daemon cache.
func TestMemoryDeltaLiveSystrap(t *testing.T) {
	bin, xfs, tap := os.Getenv("DIRTY_TEST_RUNSC"), os.Getenv("DIRTY_TEST_XFS"), os.Getenv("DIRTY_TEST_TAP")
	if bin == "" {
		t.Skip("set DIRTY_TEST_RUNSC, DIRTY_TEST_XFS and DIRTY_TEST_TAP for live Systrap test")
	}
	require.NotEmpty(t, xfs)
	require.NotEmpty(t, tap)

	root, err := os.MkdirTemp("", "dmt-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(root)) })
	live, err := os.MkdirTemp(xfs, "dmt-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(live)) })
	bundle := filepath.Join(root, "bundle")
	require.NoError(t, os.MkdirAll(filepath.Join(bundle, "rootfs"), 0755))
	build := exec.Command("cc", "-O2", "-static", "-o", filepath.Join(bundle, "rootfs", "probe"), "testdata/dirty_memory_probe.c")
	o, err := build.CombinedOutput()
	require.NoError(t, err, string(o))
	spec := exec.Command(bin, "spec")
	spec.Dir = bundle
	o, err = spec.CombinedOutput()
	require.NoError(t, err, string(o))
	file := filepath.Join(bundle, "config.json")
	b, err := os.ReadFile(file)
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(b, &cfg))
	process := cfg["process"].(map[string]any)
	process["terminal"] = false
	process["args"] = []string{"/probe"}
	process["cwd"] = "/"
	cfg["root"].(map[string]any)["readonly"] = false
	delete(cfg["linux"].(map[string]any), "resources")
	b, err = json.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, b, 0644))
	ctx := withCheckpointTenant(context.Background(), "memory-delta-test")
	const id = "memory-probe"
	format := os.Getenv("DIRTY_TEST_FILESTORE_FORMAT")
	if format == "" {
		format = "cas-indexed"
	}
	t.Logf("rwfs publication format=%s", format)
	makeClient := func(role, origin string) *Client {
		name := tap + role
		o, err := exec.Command("ip", "tuntap", "add", "mode", "tap", name).CombinedOutput()
		require.NoError(t, err, string(o))
		t.Cleanup(func() {
			out, err := exec.Command("ip", "link", "del", name).CombinedOutput()
			require.NoError(t, err, string(out))
		})
		o, err = exec.Command("ip", "link", "set", name, "up").CombinedOutput()
		require.NoError(t, err, string(o))
		iface, err := net.InterfaceByName(name)
		require.NoError(t, err)
		local := filepath.Join(live, role)
		require.NoError(t, os.Mkdir(local, 0755))
		c := NewClientWithOptions(bin, filepath.Join(root, role), Options{
			DebugLogPath:          filepath.Join(root, role+".debug"),
			ExtraArgs:             []string{"--debug=true"},
			CASPoolDir:            filepath.Join(root, "pool"),
			MemoryCASMode:         "tenant_cas",
			MemoryDirtyTracking:   role != "off",
			FilestoreFormat:       format,
			Platform:              "systrap",
			IgnoreCgroups:         true,
			FilestoreDir:          local,
			OverlayTmpfsSize:      "64M",
			IncrementalFilestores: true,
		})
		args := StartArgs{
			ID:         id,
			BundleDir:  bundle,
			UserStderr: filepath.Join(root, role+".err"),
			TenantID:   "memory-delta-test",
			Network: NetworkConfig{
				Interface:   iface,
				LinkAddress: iface.HardwareAddr,
				IP:          net.IPv4(10, 0, 0, 2),
				Gateway:     net.IPv4(10, 0, 0, 1),
				Mask:        net.CIDRMask(24, 32),
			},
		}
		if origin != "" {
			if format == "complete" {
				args.FilestoreAdoptDir = filepath.Join(origin, filestoreDirectoryName)
			} else {
				args.FilestoreCASOrigin = filepath.Join(origin, filestoreDirectoryName)
			}
		}
		require.NoError(t, c.Create(ctx, args))
		t.Cleanup(func() {
			require.NoError(t, c.Delete(ctx, id, true))
			err := unix.Unmount(filepath.Join(c.RootDir, "null-netns"), 0)
			if err != unix.EINVAL && err != unix.ENOENT {
				require.NoError(t, err)
			}
		})
		if origin == "" {
			require.NoError(t, c.Start(ctx, args))
		} else {
			require.NoError(t, c.Restore(ctx, args, filepath.Join(origin, checkpointImageName)))
		}
		return c
	}
	probe := func(c *Client, cmd string) string {
		var data []byte
		var err error
		for i := 0; i < 200; i++ {
			data, err = exec.Command(bin, append(c.globalArgs(), "exec", id, "/probe", cmd)...).CombinedOutput()
			if err == nil {
				return strings.TrimSpace(string(data))
			}
			if cmd != "?" {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		stderr, _ := os.ReadFile(c.RootDir + ".err")
		t.Fatalf("probe %s from %s: %s %v; guest: %s", cmd, c.RootDir, data, err, stderr)
		return ""
	}
	snapshot := func(c *Client, g string, incremental bool) string {
		dest := filepath.Join(root, g)
		require.NoError(t, os.Mkdir(dest, 0755))
		start := time.Now()
		require.NoError(t, c.Checkpoint(ctx, id, dest, false, true))
		refs, err := readMemoryRefs(dest, "memory-delta-test")
		require.NoError(t, err)
		t.Logf("%s logical=%d captured=%d inherited=%d stored=%d rpc=%s", g, refs.LogicalBytes, refs.CapturedBytes, refs.InheritedBytes, refs.StoredNewBytes, time.Since(start))
		log, err := os.ReadFile(c.Options.DebugLogPath)
		require.NoError(t, err)
		intervals := regexp.MustCompile(`Tasks resumed after save\. pause=([^ ]+)`).FindAllSubmatch(log, -1)
		require.NotEmpty(t, intervals)
		t.Logf("%s Sentry pause through unpause: %s", g, intervals[len(intervals)-1][1])
		if c.Options.MemoryDirtyTracking {
			require.Equal(t, refs.LogicalBytes, refs.CapturedBytes+refs.InheritedBytes)
		}
		if incremental {
			require.Greater(t, refs.InheritedBytes, uint64(1<<29))
			require.Less(t, refs.CapturedBytes, uint64(8<<20))
		}
		return dest
	}
	a := makeClient("A", "")
	base := probe(a, "?")
	g0 := snapshot(a, "G0", false)
	bClient := makeClient("B", g0)
	require.Equal(t, base, probe(bClient, "?"))
	clean := snapshot(bClient, "Gclean", true)
	single := probe(bClient, "s")
	gSingle := snapshot(bClient, "GonePage", true)
	v1 := probe(bClient, "1")
	g1 := snapshot(bClient, "G1", true)
	v2 := probe(bClient, "2")
	g2 := snapshot(bClient, "G2", true)
	require.NotEqual(t, v1, v2)
	for i, test := range []struct{ parent, value string }{{g2, v2}, {g1, v1}, {clean, base}, {gSingle, single}} {
		c := makeClient(fmt.Sprintf("C%d", i), test.parent)
		require.Equal(t, test.value, probe(c, "?"))
		if i == 0 {
			t.Logf("post-restore first-write sample (last column is P99 ns): %s", probe(c, "w"))
		}
	}
	// Interrupt publication after runsc has advanced its local tracking epoch.
	// The previous committed head must survive; the next capture must rebase.
	broken := filepath.Join(root, "failed")
	require.NoError(t, os.MkdirAll(filepath.Join(broken, pagesIndexFileName), 0755))
	headFile := filepath.Join(bClient.generationState(id), "latest.json")
	oldHead, err := os.ReadFile(headFile)
	require.NoError(t, err)
	require.Error(t, bClient.Checkpoint(ctx, id, broken, false, true))
	head, err := os.ReadFile(headFile)
	require.NoError(t, err)
	require.Equal(t, oldHead, head)
	g3 := snapshot(bClient, "G3-retry", false)
	refs, err := readMemoryRefs(g3, "memory-delta-test")
	require.NoError(t, err)
	require.Zero(t, refs.InheritedBytes)
	require.Equal(t, v2, probe(makeClient("retry", g3), "?"))
	off := makeClient("off", g2)
	require.Equal(t, v2, probe(off, "?"))
	t.Logf("tracking disabled, first-write sample (last column is P99 ns): %s", probe(off, "w"))
	snapshot(off, "off-full", false)
}
