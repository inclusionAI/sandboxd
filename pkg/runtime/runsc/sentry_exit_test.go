// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Leave a Unix socket behind to exercise the real failed Wait reconnect.
func disconnectedSentry(t *testing.T, id string, pid int) (*Handler, *Client, containerState) {
	t.Helper()
	dir := t.TempDir()
	c := NewClient("/bin/false", dir)
	require.NoError(t, os.Mkdir(filepath.Join(dir, id), 0700))
	addr := &net.UnixAddr{Name: filepath.Join(dir, "s.sock"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	require.NoError(t, err)
	listener.SetUnlinkOnClose(false)
	require.NoError(t, listener.Close())
	var state containerState
	state.ID, state.Sandbox.ID = id, id
	state.Status = "running"
	state.Sandbox.Pid = pid
	state.Sandbox.ControlSocketPath = addr.Name
	writeSentryState(t, c, id, state)
	return &Handler{runsc: c, sandboxRoot: dir}, c, state
}

func writeSentryState(t *testing.T, c *Client, id string, state containerState) {
	t.Helper()
	data, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(c.stateFilePath(id), data, 0600))
}

func TestWaitLostControlRequiresSentryExit(t *testing.T) {
	const id = "lost"
	child := exec.Command("sleep", "60")
	require.NoError(t, child.Start())
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	h, c, _ := disconnectedSentry(t, id, child.Process.Pid)
	conn, peer := waitSocketPair(t)
	require.NoError(t, c.finishStart(id, conn))
	readWaitRequest(t, peer, id)
	require.NoError(t, peer.Close())
	_, err := h.Wait(t.Context(), id)
	require.ErrorIs(t, err, unix.ECONNREFUSED, "losing both control connections cannot prove death")

	// Observe a zombie before the real parent reaps it, then a missing PID.
	require.NoError(t, child.Process.Kill())
	var info unix.Siginfo
	for {
		err = unix.Waitid(unix.P_PID, child.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	require.NoError(t, err)
	for _, phase := range []string{"zombie", "reaped"} {
		if phase == "reaped" {
			require.Error(t, child.Wait())
		}
		exit, err := h.Wait(t.Context(), id)
		require.NoError(t, err, phase)
		require.Equal(t, runtimecore.ExitFromRuntimeStop, exit.Source)
		require.Equal(t, 255, exit.ExitCode)
		require.False(t, exit.ExitedAt.IsZero())
	}
}

func TestWaitSentryFallbackAfterReattach(t *testing.T) {
	const id = "reattached"
	h, c, state := disconnectedSentry(t, id, 1<<30)
	addr := &net.UnixAddr{Name: filepath.Join(c.RootDir, "new.sock"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	require.NoError(t, err)
	defer listener.Close()
	state.Sandbox.ControlSocketPath = addr.Name
	writeSentryState(t, c, id, state)
	for _, reply := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		var exit runtimecore.Exit
		var waitErr error
		done := make(chan struct{})
		go func() {
			exit, waitErr = h.Wait(ctx, id)
			close(done)
		}()
		require.NoError(t, listener.SetDeadline(time.Now().Add(3*time.Second)))
		peer, err := listener.Accept()
		require.NoError(t, err)
		require.NoError(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
		readWaitRequest(t, peer, id)
		if reply {
			require.NoError(t, json.NewEncoder(peer).Encode(callResult{Success: true, Result: 17 << 8}))
		}
		require.NoError(t, peer.Close())
		<-done
		cancel()
		require.NoError(t, waitErr)
		if reply {
			require.Equal(t, 17, exit.ExitCode, "the guest reply wins even if the sentry is gone")
			require.NotEqual(t, runtimecore.ExitFromRuntimeStop, exit.Source)
		} else {
			require.Equal(t, 255, exit.ExitCode)
			require.Equal(t, runtimecore.ExitFromRuntimeStop, exit.Source)
		}
	}
}

func TestWaitSentryFallbackPreservesRestoreAndCancellation(t *testing.T) {
	const id = "restored"
	h, _, _ := disconnectedSentry(t, id, 1<<30)
	record := filepath.Join(h.sandboxRoot, id, restoreExitFile)
	require.NoError(t, os.WriteFile(record, nil, 0600))
	_, err := h.Wait(t.Context(), id)
	require.ErrorIs(t, err, unix.ECONNREFUSED, "the restore observer still owns the exit")
	require.NoError(t, os.WriteFile(record, binary.LittleEndian.AppendUint32(nil, 73<<8), 0600))
	exit, err := h.Wait(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, 73, exit.ExitCode)
	require.Equal(t, runtimecore.ExitFromRuntimeStop, exit.Source)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = h.Wait(ctx, id)
	require.ErrorIs(t, err, context.Canceled)
}

func TestWaitRejectsUnverifiedSentryState(t *testing.T) {
	const id = "unverified"
	h, c, original := disconnectedSentry(t, id, 1<<30)
	for name, change := range map[string]func(*containerState){
		"missing PID":       func(s *containerState) { s.Sandbox.Pid = 0 },
		"invalid PID":       func(s *containerState) { s.Sandbox.Pid = -1 },
		"oversized PID":     func(s *containerState) { s.Sandbox.Pid = 1<<32 + 42 },
		"foreign container": func(s *containerState) { s.ID = "other" },
		"foreign sentry":    func(s *containerState) { s.Sandbox.ID = "other" },
		"unstarted":         func(s *containerState) { s.Status = "created" },
	} {
		t.Run(name, func(t *testing.T) {
			state := original
			change(&state)
			writeSentryState(t, c, id, state)
			_, err := h.Wait(t.Context(), id)
			require.ErrorIs(t, err, unix.ECONNREFUSED)
		})
	}
	require.NoError(t, os.Remove(c.stateFilePath(id)))
	_, err := h.Wait(t.Context(), id)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestWaitSentryPIDReusedAsThreadID(t *testing.T) {
	// Pin two threads so we can put a live non-leader TID in the stale
	// sentry record without waiting for the kernel to recycle a PID.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	other := make(chan int)
	release := make(chan struct{})
	defer close(release)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		other <- unix.Gettid()
		<-release
	}()
	tid := <-other
	if tid == os.Getpid() {
		tid = unix.Gettid()
	}
	require.NotEqual(t, os.Getpid(), tid)

	const id = "reused-tid"
	h, _, _ := disconnectedSentry(t, id, tid)
	exit, err := h.Wait(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, runtimecore.ExitFromRuntimeStop, exit.Source)
	require.Equal(t, 255, exit.ExitCode)
}

func TestWaitSentryIdentity(t *testing.T) {
	const id = "reused"
	h, c, state := disconnectedSentry(t, id, os.Getpid())
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	var fs unix.Statfs_t
	require.NoError(t, unix.Fstatfs(fd, &fs))
	var st unix.Stat_t
	require.NoError(t, unix.Fstat(fd, &st))

	state.Sandbox.PidIdentity = st.Ino
	writeSentryState(t, c, id, state)
	_, err = h.Wait(t.Context(), id)
	require.ErrorIs(t, err, unix.ECONNREFUSED, "a live matching process must survive")

	// Simulate a different process at the same PID. The state rewrite during
	// startup must preserve every bit of the original uint64 identity.
	state.Sandbox.PidIdentity = 1<<60 + 1
	writeSentryState(t, c, id, state)
	require.NoError(t, c.markStateRunning(id))
	loaded, err := c.loadState(id)
	require.NoError(t, err)
	require.Equal(t, state.Sandbox.PidIdentity, loaded.Sandbox.PidIdentity)
	exit, err := h.Wait(t.Context(), id)
	if fs.Type != pidfsMagic {
		require.ErrorIs(t, err, unix.ECONNREFUSED, "anon_inode provides no identity proof")
		return
	}
	require.NoError(t, err)
	require.Equal(t, runtimecore.ExitFromRuntimeStop, exit.Source)
	require.Equal(t, 255, exit.ExitCode)
}
