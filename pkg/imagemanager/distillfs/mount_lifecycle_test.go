// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package distillfs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageconfig"
	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/require"
)

type pausedBlobStager struct {
	mockNydusClient
	entered chan struct{}
	release chan struct{}
}

func (s *pausedBlobStager) StageNydusBlobs(ctx context.Context, _, _, _ string) error {
	close(s.entered)
	select {
	case <-s.release:
		return errors.New("staging interrupted")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newPausedDaemon(t *testing.T) (*manager, *Daemon, *pausedBlobStager) {
	t.Helper()
	client := &pausedBlobStager{entered: make(chan struct{}), release: make(chan struct{})}
	m := &manager{root: t.TempDir(), ctx: t.Context(), nydusClient: client, stageNydusBlobs: true, daemons: map[string]*Daemon{}}
	require.NoError(t, os.Mkdir(filepath.Join(m.root, "daemon_configs"), 0700))
	require.NoError(t, m.CreateDaemon(&DaemonCreateOpt{
		ID: "stage", SourceType: "nydus", DerivedNydus: true,
		ImageURL: "example.org/team/foo@sha256:" + strings.Repeat("a", 64),
	}))
	return m, m.GetDaemon("stage"), client
}

func TestPressureGCDoesNotRetireAnAcquiredDaemon(t *testing.T) {
	m, d, stager := newPausedDaemon(t)
	done := make(chan struct{})
	var calls atomic.Int32
	d.isAliveFunc = func() bool {
		// The GC saw Stopped. Start preparation while it checks the PID.
		if calls.Add(1) == 2 {
			go func() { defer close(done); _ = d.MountContext(t.Context()) }()
			t.Cleanup(func() { close(stager.release); <-done })
			select {
			case <-stager.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("mount did not enter staging")
			}
		}
		return false
	}
	m.cleanupUnderDiskPressure()
	require.Equal(t, DaemonStateMounting, d.getState())
	require.Same(t, d, m.GetDaemon("stage"))
	require.DirExists(t, d.meta.DaemonDir)
}

func TestRetiredDaemonCannotTouchReplacement(t *testing.T) {
	m, d, _ := newPausedDaemon(t)
	d.mu.Lock() // Stopped, immediately before publishing Mounting.
	require.Error(t, m.CleanupDaemon("stage"))
	d.mu.Unlock()
	require.NoError(t, m.CleanupDaemon("stage"))
	require.NoError(t, m.CreateDaemon(&DaemonCreateOpt{ID: "stage", SourceType: "nydus", ImageURL: d.meta.ImageURL}))
	replacement := m.GetDaemon("stage")
	require.NoError(t, os.WriteFile(replacement.meta.PidFilePath, []byte("new-generation"), 0600))
	require.ErrorIs(t, d.MountContext(t.Context()), os.ErrNotExist)
	require.NoError(t, d.Unmount())
	d.remount()
	m.mu.Lock()
	err := m.removeStoppedDaemon(d)
	m.mu.Unlock()
	require.Error(t, err)
	require.Same(t, replacement, m.GetDaemon("stage"))
	pid, err := os.ReadFile(replacement.meta.PidFilePath)
	require.NoError(t, err)
	require.Equal(t, "new-generation", string(pid))
}

func TestOptionalMountTimeoutDuringAutomaticRemount(t *testing.T) {
	_, d, stager := newPausedDaemon(t)
	d.setState(DaemonStateRunning)
	done := make(chan struct{})
	go func() { defer close(done); d.remount() }()
	defer func() { close(stager.release); <-done }()
	select {
	case <-stager.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("automatic remount did not enter staging")
	}
	parent, cancelParent := context.WithTimeout(t.Context(), time.Second)
	defer cancelParent()
	child, cancel := context.WithTimeout(parent, 25*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- d.MountContext(child) }()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NoError(t, parent.Err())
		require.Equal(t, DaemonStateMounting, d.getState())
		require.False(t, d.userStopped.Load())
	case <-parent.Done():
		t.Fatal("waiting for the daemon consumed the OCI fallback budget")
	}
}

func TestCachedNydusMountNeedsLiveMatchingExport(t *testing.T) {
	alive := true
	d := newTestDaemon("cache")
	d.meta.MountPoint = "/mnt/cache"
	d.meta.SourceType = "nydus"
	d.isAliveFunc = func() bool { return alive }
	d.setState(DaemonStateRunning)
	entry := &mountinfo.Info{Mountpoint: d.meta.MountPoint, Root: "/", FSType: "fuse.distillfs"}
	mounts := []*mountinfo.Info{entry}
	read := func(filter mountinfo.FilterFunc) ([]*mountinfo.Info, error) {
		var matched []*mountinfo.Info
		for _, m := range mounts {
			if skip, _ := filter(m); !skip {
				matched = append(matched, m)
			}
		}
		return matched, nil
	}
	require.True(t, d.healthyNydusMount("", read))
	require.True(t, d.healthyNydusMount(d.MountPoint(), read))
	require.False(t, d.healthyNydusMount("/replacement", read))
	alive = false
	require.False(t, d.healthyNydusMount("", read))
	alive = true
	d.setState(DaemonStateStopped)
	require.False(t, d.healthyNydusMount("", read))
	d.setState(DaemonStateRunning)
	entry.FSType = "overlay"
	require.False(t, d.healthyNydusMount("", read))
	entry.FSType = "fuse"
	mounts = append(mounts, entry)
	require.False(t, d.healthyNydusMount("", read))
	mounts = nil
	require.False(t, d.healthyNydusMount("", read))
	require.False(t, HealthyNydusMount(newTestManager(nil), "absent", ""))
}

func TestRecoveryAbortStopsWatchWithoutRemount(t *testing.T) {
	d := newTestDaemon("adopted")
	ctx, cancel := context.WithCancel(t.Context())
	d.ctx = ctx
	d.stopChan = make(chan struct{})
	d.isAliveFunc = func() bool { return true }
	d.setState(DaemonStateRunning)
	d.startWatch()
	cancel()
	select {
	case <-d.stopChan:
	case <-time.After(time.Second):
		t.Fatal("old watcher survived abort")
	}
	require.Equal(t, DaemonStateRunning, d.getState())
	require.False(t, d.userStopped.Load())
}

func TestMountReturnsIndependentMetadata(t *testing.T) {
	d := newTestDaemon("snapshot")
	d.isAliveFunc = func() bool { return true }
	d.setState(DaemonStateRunning)
	d.meta.Env = []string{"VERSION=A"}
	d.meta.ImageProcess = &imageconfig.Process{Cmd: []string{"version-a"}}
	env, process, err := d.MountImageContext(t.Context())
	require.NoError(t, err)
	d.meta.Env[0] = "VERSION=B"
	d.meta.ImageProcess.Cmd[0] = "version-b"
	require.Equal(t, "VERSION=A", env[0])
	require.Equal(t, "version-a", process.Cmd[0])
}
