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
	r, err := checkpointRootPaths("", "")
	require.NoError(t, err)
	require.Zero(t, r)
	for _, pair := range [][2]string{
		{"", "/ro"}, {"/rw", ""}, {"rw", "/ro"}, {"/rw", "/ro/../rw"},
		{"/", "/ro"}, {"/rw", "/rw"}, {"/rw", "/rw/ro"}, {"/ro/rw", "/ro"},
	} {
		_, err := checkpointRootPaths(pair[0], pair[1])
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

func TestLegacyCheckpointReceipt(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "incremental.json"), []byte("{}"), 0600))
	_, _, err := openRestoreFiles(filepath.Join(dir, checkpointImageName))
	require.ErrorContains(t, err, "legacy incremental.json")
	_, err = prepareAutomaticImage(filepath.Join(dir, checkpointImageName))
	require.ErrorContains(t, err, "legacy incremental.json")
}

func TestMixedRunscCheckpointLayouts(t *testing.T) {
	for _, marker := range []string{checkpointImageName, filestoreDirectoryName} {
		t.Run(marker, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, "runsc"), 0700))
			require.NoError(t, os.Symlink("missing", filepath.Join(dir, marker)))
			img := filepath.Join(dir, checkpointImageName)
			_, _, err := openRestoreFiles(img)
			require.ErrorContains(t, err, "mixed full and incremental")
			_, err = prepareAutomaticImage(img)
			require.ErrorContains(t, err, "mixed full and incremental")
		})
	}
}

func TestIncompleteRestoreMarker(t *testing.T) {
	for _, name := range []string{"memory-delta.json", "checkpoint.resume-publish.tmp", "filestores/filestores.resume-publish.tmp"} {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, "filestores"), 0700))
		require.NoError(t, os.Symlink("missing", filepath.Join(dir, name)))
		err := rejectIncomplete(dir)
		require.ErrorContains(t, err, "incomplete checkpoint")
		_, _, err = openRestoreFiles(filepath.Join(dir, checkpointImageName))
		require.ErrorContains(t, err, "incomplete checkpoint")
	}
}

func TestOpenCheckpointSubdirRejectsSameDeviceBindMount(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "rw")
	sub := artifactPath(root, "e23df965-5a99-49f0-a8b5-90c319024b3b")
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
	h := Handler{runsc: &Client{Options: Options{views: &checkpointViews{roots: roots}}}}
	require.ErrorIs(t, h.ValidateCheckpointOutput(sub), unix.EXDEV)
}
