// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/distillfs"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/oci"
)

// Recover a daemon with a real PID and a readable directory in place of FUSE.
func localNydus(t *testing.T, image string) (distillfs.Manager, *distillfs.Daemon) {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "empty.json")
	require.NoError(t, os.WriteFile(cfg, []byte("{}"), 0600))
	meta := distillfs.DaemonMeta{
		ID: generateNydusID(image), ImageURL: image, SourceType: "nydus",
		PidFilePath: filepath.Join(dir, "pid"), CfgPath: cfg, MountPoint: t.TempDir(),
	}
	// Keep a real process with the same ownership arguments as distill-fs.
	cmd := exec.CommandContext(t.Context(), "sh", "-c", "read -r unused", "mount",
		"--pid-file", meta.PidFilePath, "--mountpoint", meta.MountPoint)
	input, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = input.Close()
		_ = cmd.Wait()
	})
	bin, err := filepath.EvalSymlinks(cmd.Path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(meta.PidFilePath, []byte(strconv.Itoa(cmd.Process.Pid)), 0600))
	data, err := json.Marshal(meta)
	require.NoError(t, err)
	configs := filepath.Join(dir, "daemon_configs")
	require.NoError(t, os.Mkdir(configs, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(configs, "daemon.json"), data, 0600))
	m, err := distillfs.NewManager(&distillfs.ManagerConfig{Root: dir, BinPath: bin, DisableCgroup: true,
		OSSCfgPath: cfg, NydusCfgPath: cfg, OSSAuthsPath: cfg, RegistryAuthsPath: cfg})
	require.NoError(t, err)
	d := m.GetDaemon(meta.ID)
	require.NotNil(t, d)
	require.True(t, d.IsAlive())
	return m, d
}

func TestMountOCIReusesLocalNydus(t *testing.T) {
	var probes atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		http.NotFound(w, r)
	}))
	defer registry.Close()
	host := strings.TrimPrefix(registry.URL, "http://")
	client, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
	require.NoError(t, err)
	manager, err := oci.NewManager(t.TempDir(), "", client)
	require.NoError(t, err)
	defer manager.Close()
	base := host + "/team/image:v1"
	const suffix = "_nydus_v3"
	m, d := localNydus(t, base+suffix)
	w, err := NewHttpWorker(&HttpWorkerConfig{
		Manager: m, OCIManager: manager, NydusSuffix: suffix,
		NydusClient: nydus.NewRegistryClientFromShared(client),
		DBPath:      filepath.Join(t.TempDir(), "mounts.db"),
	})
	require.NoError(t, err)
	t.Cleanup(w.Close)

	witness := filepath.Join(d.MountPoint(), "witness")
	require.NoError(t, os.WriteFile(witness, []byte("visible"), 0600))
	mount := func(image string) {
		t.Helper()
		w.nydusCache.Clear()
		resp, err := w.MountOCI(t.Context(), &OCIMountRequest{ImageURL: image})
		require.Zero(t, probes.Load())
		require.NoError(t, err)
		require.Equal(t, d.MountPoint(), resp.MountPath)
	}
	release := func(image string) {
		t.Helper()
		require.NoError(t, w.UmountOCI(&OCIUmountRequest{ImageURL: image}))
	}

	mount(base) // A: rootfs
	mount(base) // B: volume
	release(base)
	require.True(t, d.IsAlive())
	mount(base) // C: new rootfs after cache expiry
	release(base)
	require.True(t, d.IsAlive())
	data, err := os.ReadFile(witness)
	require.NoError(t, err)
	require.Equal(t, "visible", string(data))

	// Keep the reaper busy so a fresh acquire wins the race deterministically.
	const busy = "busy"
	func() {
		unlock, err := w.imageOperations.Acquire(t.Context(), busy)
		require.NoError(t, err)
		defer unlock()
		w.releases.Add(busy)
		release(base)
		mount(base)
		mount(base + suffix)
		w.releases.Add("after")
	}()
	// The pending release must not drop a reacquired reference.
	require.Eventually(t, func() bool { return w.releases.Len() == 0 }, time.Second, time.Millisecond)
	value, ok := w.imageRefs.Load(base)
	require.True(t, ok)
	require.Equal(t, 1, value.(imageRef).refs)
	release(base)
	require.True(t, d.IsAlive())
	release(base + suffix)
	w.releases.ShutDown()
	w.reaper.Wait()
	require.False(t, d.IsAlive())
}
