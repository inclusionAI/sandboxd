// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/inclusionAI/sandboxd/config"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestCheckpointRoots(t *testing.T) {
	r, err := newCheckpointRoots("", "")
	require.NoError(t, err)
	require.Zero(t, r)
	for _, pair := range [][2]string{
		{"", "/ro"}, {"/rw", ""}, {"rw", "/ro"}, {"/rw", "/ro/../rw"},
		{"/", "/ro"}, {"/rw", "/rw"}, {"/rw", "/rw/ro"}, {"/ro/rw", "/ro"},
	} {
		_, err := newCheckpointRoots(pair[0], pair[1])
		require.Error(t, err, pair)
	}
}

func TestMapCheckpointRoot(t *testing.T) {
	for _, path := range []string{"/rw", "/rw/a/b", "/rw-other/a", "/else/rw/a"} {
		view, err := mapRoot(path, "/rw", "/ro")
		require.NoError(t, err)
		if path == "/rw" || path == "/rw/a/b" {
			require.Equal(t, "/ro"+path[3:], view)
		} else {
			require.Equal(t, path, view)
		}
		back, err := mapRoot(view, "/ro", "/rw")
		require.NoError(t, err)
		require.Equal(t, path, back)
	}
	for _, path := range []string{"/rw/../a", "/rw//a", "relative", "/rw/./a", "/rw/a\x00"} {
		_, err := mapRoot(path, "/rw", "/ro")
		require.Error(t, err)
	}
}

func TestCheckpointProbeRejectsWritableAndMissing(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	require.NoError(t, err)
	defer f.Close()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "probe"), []byte("intact"), 0600))
	require.ErrorContains(t, verifyCheckpointReadOnly(int(f.Fd()), "probe"), "is writable")
	require.ErrorIs(t, verifyCheckpointReadOnly(int(f.Fd()), "missing"), unix.ENOENT)
	data, err := os.ReadFile(filepath.Join(dir, "probe"))
	require.NoError(t, err)
	require.Equal(t, "intact", string(data))
}

func TestIncompleteRestoreMarker(t *testing.T) {
	for _, name := range []string{"memory-delta.json", "checkpoint.resume-publish.tmp", "filestores/filestores.resume-publish.tmp"} {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, "filestores"), 0700))
		require.NoError(t, os.Symlink("missing", filepath.Join(dir, name)))
		_, err := (checkpointRoots{}).restoreDir(dir)
		require.ErrorContains(t, err, "incomplete checkpoint")
		_, _, err = openRestoreFiles(filepath.Join(dir, checkpointImageName))
		require.ErrorContains(t, err, "incomplete checkpoint")
	}
}

func TestOpenCheckpointSubdirRejectsSameDeviceBindMount(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "rw")
	sub := filepath.Join(root, "sub")
	other := filepath.Join(base, "other")
	for _, d := range []string{sub, other} {
		require.NoError(t, os.MkdirAll(d, 0700))
	}
	if err := unix.Mount(other, sub, "", unix.MS_BIND, ""); err != nil {
		if err == unix.EPERM {
			t.Skip("bind mount requires CAP_SYS_ADMIN")
		}
		require.NoError(t, err)
	}
	t.Cleanup(func() { _ = unix.Unmount(sub, 0) })

	var dev uint64
	fd, err := openCheckpointDir(root, &dev)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))

	_, err = openCheckpointSubdir(root, &dev, sub)
	require.ErrorIs(t, err, unix.EXDEV, "same-device sub-bind-mount must be rejected by RESOLVE_NO_XDEV")

	roots := checkpointRoots{rw: root, ro: filepath.Join(base, "ro"), rwDev: dev, roDev: dev + 1}
	require.ErrorIs(t, roots.checkCloneMount(sub), unix.EXDEV)

	// Verify restoreDir rejects same-device sub-bind-mount under rw as well.
	require.ErrorIs(t, func() error {
		_, e := roots.restoreDir(sub)
		return e
	}(), unix.EXDEV)
}

func TestReconcileOrphanGenerationAfterCrashBeforeExec(t *testing.T) {
	fsDir := t.TempDir()
	rwRoot := t.TempDir()
	roRoot := t.TempDir()
	var rwDev, roDev uint64
	fd, err := openCheckpointDir(rwRoot, &rwDev)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	fd, err = openCheckpointDir(roRoot, &roDev)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))

	// Create a valid origin directory on rwRoot with filestore-0 + pages.img.
	originDir := filepath.Join(rwRoot, "origin")
	originFS := filepath.Join(originDir, "filestores")
	require.NoError(t, os.MkdirAll(originFS, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(originDir, checkpointImageName), []byte("ckpt"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(originDir, checkpointPagesName), []byte("pages"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(originFS, "filestore-0"), []byte("fs0"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(originFS, filestoreManifestName), []byte(`{"filestores":[{"file":"filestore-0"}]}`), 0600))

	// Use rwRoot as both rw and a separate simulated pin root for direct unit testing.
	roots := checkpointRoots{rw: rwRoot, ro: rwRoot, rwDev: rwDev, roDev: rwDev}
	c := NewClientWithOptions("/missing", t.TempDir(), Options{
		FilestoreDir:    fsDir,
		checkpointRoots: roots,
	})

	// Simulate Linkat + pin creation succeeding, followed by process crash BEFORE runsc create exec.
	const crashedID = "sbox-crashed-before-exec"
	const liveID = "sbox-live-keep"
	const pendingID = "sbox-pending-keep"
	require.NoError(t, c.createGenerationState(crashedID, originFS))
	require.NoError(t, c.createGenerationState(liveID, ""))
	require.NoError(t, c.createGenerationState(pendingID, ""))
	require.NoError(t, os.WriteFile(filepath.Join(c.generationState(pendingID), "pending.json"), []byte(`{"ID":"sbox-pending-keep"}`), 0600))

	pinPathBytes, err := os.ReadFile(filepath.Join(c.generationState(crashedID), "pin"))
	require.NoError(t, err)
	pinPath := string(pinPathBytes)
	require.FileExists(t, filepath.Join(pinPath, "filestore-0"))
	require.FileExists(t, filepath.Join(pinPath, checkpointPagesName))

	// Before startup recovery, reusing crashedID fails with EEXIST.
	require.ErrorIs(t, c.createGenerationState(crashedID, ""), os.ErrExist)

	// Startup recovery knows only liveID is active; crashedID has no metadata, no runtime state, no pending.json.
	require.NoError(t, c.reconcileOrphanGenerations(t.Context(), map[string]bool{liveID: true}))

	require.NoDirExists(t, pinPath, "orphan remote pin must be removed")
	require.NoDirExists(t, c.generationState(crashedID), "orphan local generation dir must be removed")
	require.DirExists(t, c.generationState(liveID), "active sandbox generation must be preserved")
	require.DirExists(t, c.generationState(pendingID), "pending sandbox generation must be preserved")

	// After startup recovery, the same ID can be cleanly recreated.
	require.NoError(t, c.createGenerationState(crashedID, ""))
	require.NoError(t, c.removeGenerationState(crashedID))
}

func TestPendingCheckpointProtectsDeleteAndSweep(t *testing.T) {
	c := NewClientWithOptions("/missing", t.TempDir(), Options{FilestoreDir: t.TempDir()})
	const id = "sbox-pending"
	require.NoError(t, c.createGenerationState(id, ""))
	dir := c.generationState(id)
	for _, name := range []string{"images-a", "frozen-b"} {
		require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0700))
	}
	require.NoError(t, storeJSON(dir, "pending.json", capture{ID: id, Images: "images-a", Frozen: "frozen-b"}))
	require.NoError(t, recoverGenerationCaches(c.Options.FilestoreDir))
	require.ErrorContains(t, c.Delete(t.Context(), id, true), "CHECKPOINT_PUBLISH_PENDING")
	require.ErrorContains(t, c.removeGenerationState(id), "CHECKPOINT_PUBLISH_PENDING")
	for _, name := range []string{"images-a", "frozen-b"} {
		require.DirExists(t, filepath.Join(dir, name))
	}
}

func TestPublishCheckpointRejectsReadonlyRootBeforeIntent(t *testing.T) {
	root := t.TempDir()
	sandboxRoot := filepath.Join(root, "containers")
	fsDir := filepath.Join(root, "filestore")
	require.NoError(t, os.MkdirAll(fsDir, 0700))
	const id = "sbox-ro-guard"
	bundle := filepath.Join(sandboxRoot, id)
	require.NoError(t, os.MkdirAll(bundle, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(bundle, config.SandboxSpecFile), []byte(`{"root":{"path":"rootfs","readonly":true}}`), 0600))

	c := NewClientWithOptions("/nonexistent-runsc", filepath.Join(root, "runsc"), Options{
		FilestoreDir: fsDir,
	})
	require.NoError(t, c.createGenerationState(id, ""))
	h := &Handler{runsc: c, sandboxRoot: sandboxRoot, filestoreDir: fsDir}

	dst := filepath.Join(t.TempDir(), "ckpt")
	require.NoError(t, os.MkdirAll(dst, 0700))
	err := h.PublishCheckpoint(t.Context(), runtimecore.CheckpointConfig{ID: id, Directory: dst}, false, func(context.Context, string) error { return nil })
	require.ErrorContains(t, err, "writable root filestore")
	_, pending, err := h.CheckpointState(id)
	require.NoError(t, err)
	require.False(t, pending, "read-only guard must reject before writing pending.json")
}

func TestPublishCheckpointRollsBackUnstartedPending(t *testing.T) {
	setup := func(t *testing.T, bin string) (*Handler, *Client, string, string, string) {
		t.Helper()
		root := t.TempDir()
		sandboxRoot := filepath.Join(root, "containers")
		fsDir := filepath.Join(root, "filestore")
		rwRoot := filepath.Join(root, "rw")
		require.NoError(t, os.MkdirAll(fsDir, 0700))
		require.NoError(t, os.MkdirAll(rwRoot, 0700))
		var rwDev uint64
		fd, err := openCheckpointDir(rwRoot, &rwDev)
		require.NoError(t, err)
		require.NoError(t, unix.Close(fd))

		const id = "sbox-unstarted"
		bundle := filepath.Join(sandboxRoot, id)
		require.NoError(t, os.MkdirAll(bundle, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(bundle, config.SandboxSpecFile), []byte(`{"root":{"path":"rootfs","readonly":false}}`), 0600))

		roots := checkpointRoots{rw: rwRoot, ro: rwRoot, rwDev: rwDev, roDev: rwDev}
		c := NewClientWithOptions(bin, filepath.Join(root, "runsc"), Options{
			FilestoreDir:        fsDir,
			MemoryDirtyTracking: true,
			checkpointRoots:     roots,
		})
		require.NoError(t, c.createGenerationState(id, ""))

		// Seed a prior complete memory parent so stoppingParent creates stopping-parent-pages.img.
		parentDir := filepath.Join(rwRoot, "prior")
		require.NoError(t, os.MkdirAll(parentDir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(parentDir, checkpointPagesName), make([]byte, 4096), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(parentDir, "incremental.json"), []byte(`{"generation":"gen-1","memory":{"mainBytes":4096,"capturedBytes":4096,"inheritedBytes":0}}`), 0600))
		stateDir := c.generationState(id)
		require.NoError(t, os.MkdirAll(filepath.Join(stateDir, "frozen-prev"), 0700))
		require.NoError(t, storeJSON(stateDir, "latest.json", map[string]string{"generation": "gen-1", "frozen": "frozen-prev", "remote": parentDir}))

		dst := filepath.Join(rwRoot, "out")
		require.NoError(t, os.MkdirAll(dst, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dst, "extra_images.json"), []byte(`{}`), 0600))
		pinBytes, err := os.ReadFile(filepath.Join(stateDir, "pin"))
		require.NoError(t, err)
		h := &Handler{runsc: c, sandboxRoot: sandboxRoot, filestoreDir: fsDir}
		return h, c, id, dst, filepath.Join(string(pinBytes), "stopping-parent-pages.img")
	}

	t.Run("exec-start-failed", func(t *testing.T) {
		h, c, id, dst, stopLink := setup(t, filepath.Join(t.TempDir(), "does-not-exist"))
		err := h.PublishCheckpoint(t.Context(), runtimecore.CheckpointConfig{ID: id, Directory: dst}, false, func(context.Context, string) error { return nil })
		require.Error(t, err)
		_, pending, stateErr := h.CheckpointState(id)
		require.NoError(t, stateErr)
		require.False(t, pending, "exec start failure must roll back pending.json")
		require.NoDirExists(t, filepath.Join(c.generationState(id), "pending-aux"))
		require.NoFileExists(t, stopLink)
		require.NoError(t, c.removeGenerationState(id), "live instance must not be locked out of Delete")
	})

	t.Run("canceled-after-intent", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "fake-runsc")
		require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0755))
		h, c, id, dst, stopLink := setup(t, bin)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		prevHook := beforeCaptureHook
		beforeCaptureHook = func() {
			// Verify pending.json was persisted, then cancel immediately before cmd.Start().
			require.FileExists(t, filepath.Join(c.generationState(id), "pending.json"))
			cancel()
		}
		t.Cleanup(func() { beforeCaptureHook = prevHook })

		err := h.PublishCheckpoint(ctx, runtimecore.CheckpointConfig{ID: id, Directory: dst}, false, func(context.Context, string) error { return nil })
		require.ErrorIs(t, err, context.Canceled)
		_, pending, stateErr := h.CheckpointState(id)
		require.NoError(t, stateErr)
		require.False(t, pending, "context canceled before cmd.Start must roll back pending.json")
		require.NoDirExists(t, filepath.Join(c.generationState(id), "pending-aux"))
		require.NoFileExists(t, stopLink)
	})

	t.Run("fsync-after-write-failed", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "fake-runsc")
		require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0755))
		h, c, id, dst, stopLink := setup(t, bin)
		stateDir := c.generationState(id)
		prevFsync := fsyncDirFn
		fsyncDirFn = func(dir string) error {
			if dir == stateDir {
				if _, err := os.Lstat(filepath.Join(stateDir, "pending.json")); err == nil {
					return errors.New("injected fsync failure after pending rename")
				}
			}
			return fsyncDir(dir)
		}
		t.Cleanup(func() { fsyncDirFn = prevFsync })

		err := h.PublishCheckpoint(t.Context(), runtimecore.CheckpointConfig{ID: id, Directory: dst}, false, func(context.Context, string) error { return nil })
		require.ErrorContains(t, err, "injected fsync failure")
		_, pending, stateErr := h.CheckpointState(id)
		require.NoError(t, stateErr)
		require.False(t, pending, "fsync failure after pending.json rename must roll back pending.json")
		require.NoDirExists(t, filepath.Join(stateDir, "pending-aux"))
		require.NoFileExists(t, stopLink)
	})

	t.Run("started-then-failed-preserves-pending", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "failing-runsc")
		require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\necho capture failed >&2\nexit 1\n"), 0755))
		h, c, id, dst, stopLink := setup(t, bin)
		err := h.PublishCheckpoint(t.Context(), runtimecore.CheckpointConfig{ID: id, Directory: dst}, false, func(context.Context, string) error { return nil })
		require.ErrorContains(t, err, "capture failed")
		_, pending, stateErr := h.CheckpointState(id)
		require.NoError(t, stateErr)
		require.True(t, pending, "failure after cmd.Start succeeded must preserve pending.json")
		require.DirExists(t, filepath.Join(c.generationState(id), "pending-aux"))
		require.FileExists(t, stopLink)
	})

	t.Run("retry-start-failed-preserves-pending", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "list-only-runsc")
		// List reports exited, then we swap binary to missing before retry capture.
		h, c, id, dst, _ := setup(t, bin)
		stateDir := c.generationState(id)
		require.NoError(t, os.MkdirAll(filepath.Join(stateDir, "images-r"), 0700))
		require.NoError(t, os.MkdirAll(filepath.Join(stateDir, "frozen-r"), 0700))
		require.NoError(t, os.MkdirAll(filepath.Join(stateDir, "pending-aux"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, "images-r", "checkpoint.resume-publish.tmp"), nil, 0600))
		require.NoError(t, storeJSON(stateDir, "pending.json", capture{ID: id, Images: "images-r", Frozen: "frozen-r"}))
		// Binary succeeds for `list` (stopped), then fails for `checkpoint` via missing exec after hook?
		// Simpler: list prints exited JSON, then beforeCaptureHook swaps c.Binary to nonexistent!
		require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\nprintf '[{\"id\":\"%s\",\"status\":\"stopped\",\"pid\":0}]\\n' "+id+"\n"), 0755))
		prevHook := beforeCaptureHook
		beforeCaptureHook = func() { c.Binary = filepath.Join(t.TempDir(), "missing-on-retry") }
		t.Cleanup(func() { beforeCaptureHook = prevHook })

		err := h.PublishCheckpoint(t.Context(), runtimecore.CheckpointConfig{ID: id, Directory: dst}, true, func(context.Context, string) error { return nil })
		require.Error(t, err)
		_, pending, stateErr := h.CheckpointState(id)
		require.NoError(t, stateErr)
		require.True(t, pending, "retry failure must never delete pending.json")
		require.DirExists(t, filepath.Join(stateDir, "pending-aux"))
	})
}
