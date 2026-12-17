// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The test executable models a standalone daemon. The systemd E2E exercises
// placement in a real service's slice and cleanup after the daemon is killed.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == RestoreObserverCommand {
		protect := func() error {
			if os.Getenv("SANDBOXD_TEST_SCOPE_FAILURE") == "1" {
				return errors.New("scope permission denied")
			}
			return nil
		}
		if err := observeRestoreCreate(os.Args[2:], os.NewFile(3, "ready"), os.NewFile(4, "exit"), protect); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestObserveRestoreCreate(t *testing.T) {
	bundle := t.TempDir()
	state := filepath.Join(bundle, "native.state")
	gate := filepath.Join(bundle, "release")
	// Model runsc create detaching its sentry. Release the older sentry only
	// after another attempt with the same ID has published its own record.
	const create = `(i=0; while [ ! -e "$2" ] && [ "$i" -lt 500 ]; do sleep .01; i=$((i+1)); done; exit "$3") & printf '{"sandbox":{"pid":%d}}' "$!" > "$1"`
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, createObserved(ctx, exec.Command("sh", "-c", create, "create", state, gate, "42"), state, bundle))
	_, err := restoredSentryExit(bundle)
	require.ErrorIs(t, err, io.EOF)
	old, err := os.Open(filepath.Join(bundle, restoreExitFile))
	require.NoError(t, err)
	defer old.Close()
	next := filepath.Join(bundle, "next-release")
	require.NoError(t, createObserved(ctx, exec.Command("sh", "-c", create, "create", state, next, "73"), state, bundle))
	require.NoError(t, os.WriteFile(next, nil, 0600))
	require.NoError(t, os.WriteFile(gate, nil, 0600))
	require.Eventually(t, func() bool {
		info, err := old.Stat()
		return err == nil && info.Size() == 4
	}, 4*time.Second, 10*time.Millisecond)
	var raw uint32
	require.NoError(t, binary.Read(old, binary.LittleEndian, &raw))
	require.EqualValues(t, 42, unix.WaitStatus(raw).ExitStatus())
	var exit runtimecore.Exit
	require.Eventually(t, func() bool {
		exit, err = restoredSentryExit(bundle)
		return err == nil
	}, 4*time.Second, 10*time.Millisecond)
	require.Equal(t, 73, exit.ExitCode)
	require.Equal(t, runtimecore.ExitFromRuntimeStop, exit.Source)
	again, err := restoredSentryExit(bundle)
	require.NoError(t, err)
	require.Equal(t, exit, again)

	deniedGate := filepath.Join(bundle, "denied-release")
	denied := exec.Command("sh", "-c", create, "create", state, deniedGate, "73")
	denied.Env = append(os.Environ(), "SANDBOXD_TEST_SCOPE_FAILURE=1")
	err = createObserved(ctx, denied, state, bundle)
	require.NoError(t, os.WriteFile(deniedGate, nil, 0600))
	require.ErrorContains(t, err, "protect runsc exit observer across service restart: scope permission denied")
	_, err = restoredSentryExit(bundle)
	require.ErrorIs(t, err, io.EOF)

	require.ErrorContains(t, createObserved(ctx, exec.Command("/bin/false"), state, bundle), "exit status 1")
	require.ErrorContains(t, createObserved(ctx, exec.Command("sh", "-c", `printf '{"sandbox":{"pid":1}}' > "$1"`, "create", state), state, bundle), "sentry child")
	timeout, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()
	require.ErrorIs(t, createObserved(timeout, exec.Command("sleep", "10"), state, bundle), context.DeadlineExceeded)
}

func TestObserverReapsLateHelper(t *testing.T) {
	bundle := t.TempDir()
	state := filepath.Join(bundle, "native.state")
	gate := filepath.Join(bundle, "release")
	defer os.WriteFile(gate, nil, 0600)
	// The helper must still belong to the observer after the sentry exits.
	const create = `(i=0; while [ ! -e "$2" ] && [ "$i" -lt 500 ]; do sleep .01; i=$((i+1)); done) &
echo "$! $PPID" > "$1.pids"
(exit 37) & printf '{"sandbox":{"pid":%d}}' "$!" > "$1"`
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, createObserved(ctx, exec.Command("sh", "-c", create, "create", state, gate), state, bundle))
	data, err := os.ReadFile(state + ".pids")
	require.NoError(t, err)
	pids := strings.Fields(string(data))
	require.Len(t, pids, 2)
	helper := filepath.Join("/proc", pids[0], "status")
	observer := filepath.Join("/proc", pids[1])
	require.Eventually(t, func() bool {
		exit, err := restoredSentryExit(bundle)
		return err == nil && exit.ExitCode == 37
	}, 3*time.Second, 10*time.Millisecond)
	data, err = os.ReadFile(helper)
	require.NoError(t, err)
	require.Contains(t, string(data), "PPid:\t"+pids[1]+"\n")
	require.NoError(t, os.WriteFile(gate, nil, 0600))
	require.Eventually(t, func() bool {
		_, err := os.Stat(observer)
		return os.IsNotExist(err)
	}, 4*time.Second, 10*time.Millisecond)
	require.NoFileExists(t, helper)
	exit, err := restoredSentryExit(bundle)
	require.NoError(t, err)
	require.Equal(t, 37, exit.ExitCode)
}

// Run the test binary under unshare --fork --pid --mount-proc to exercise
// the ordinary create path with sandboxd as the namespace init.
func TestPID1ReapsRunscCreate(t *testing.T) {
	if os.Getpid() != 1 {
		t.Skip("requires a private PID namespace")
	}
	root := t.TempDir()
	client := NewClientWithOptions(filepath.Join(root, "runsc"), root, Options{FilestoreDir: root})
	t.Setenv("STATE", client.stateFilePath("fresh"))
	const script = `#!/bin/sh
(sleep .1) &
echo "$!" > "$STATE.helper"
(exit 0) &
printf '{"sandbox":{"pid":%d}}' "$!" > "$STATE"
`
	require.NoError(t, os.WriteFile(client.Binary, []byte(script), 0700))
	require.NoError(t, client.Create(t.Context(), StartArgs{ID: "fresh", BundleDir: root}))
	data, err := os.ReadFile(client.stateFilePath("fresh") + ".helper")
	require.NoError(t, err)
	helper := filepath.Join("/proc", strings.TrimSpace(string(data)))
	require.Eventually(t, func() bool {
		_, err := os.Stat(helper)
		return os.IsNotExist(err)
	}, 3*time.Second, 10*time.Millisecond)
}

type unavailableWaitClient struct{ successfulRunscClient }

func (unavailableWaitClient) Wait(ctx context.Context, _ string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return 0, io.EOF
}

func TestRestoreExitSourceAndIncompleteRecords(t *testing.T) {
	root := t.TempDir()
	id := "restored"
	bundle := filepath.Join(root, id)
	require.NoError(t, os.Mkdir(bundle, 0700))
	path := filepath.Join(bundle, restoreExitFile)
	h := &Handler{sandboxRoot: root, runsc: unavailableWaitClient{}}
	for _, data := range [][]byte{nil, {1}, {0, 0, 0}, {0, 0, 0, 0, 0}, {0x7f, 0x13, 0, 0}} {
		require.NoError(t, os.WriteFile(path, data, 0600))
		_, err := h.Wait(t.Context(), id)
		require.Error(t, err)
	}
	for _, raw := range []uint32{0, 2 << 8, 73 << 8, 99 << 8, 128 << 8, 137 << 8, uint32(unix.SIGKILL)} {
		require.NoError(t, os.WriteFile(path, binary.LittleEndian.AppendUint32(nil, raw), 0600))
		exit, err := h.Wait(t.Context(), id)
		require.NoError(t, err)
		want, err := decodeWaitStatus(&raw)
		require.NoError(t, err)
		require.Equal(t, want, exit.ExitCode)
		require.Equal(t, runtimecore.ExitFromRuntimeStop, exit.Source)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := h.Wait(canceled, id)
	require.ErrorIs(t, err, context.Canceled)
	h.runsc = successfulRunscClient{}
	exit, err := h.Wait(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, 0, exit.ExitCode) // native guest Wait wins over the host record
	require.NotEqual(t, runtimecore.ExitFromRuntimeStop, exit.Source)
	require.NoError(t, h.Delete(t.Context(), id))
	_, err = restoredSentryExit(bundle)
	require.ErrorIs(t, err, os.ErrNotExist)
}
