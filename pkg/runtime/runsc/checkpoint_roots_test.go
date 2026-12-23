// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"os"
	"path/filepath"
	"testing"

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
