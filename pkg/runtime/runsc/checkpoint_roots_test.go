// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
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
	cfg := config.Config{RootDir: t.TempDir()}
	cfg.RuntimeConfig.FilestoreDir = t.TempDir()
	cfg.RuntimeConfig.Runsc.CheckpointRWRoot = t.TempDir()
	cfg.RuntimeConfig.Runsc.CheckpointRORoot = t.TempDir()
	_, err = NewHandler(cfg, "runsc", nil)
	require.ErrorContains(t, err, "require incremental")
	cfg.RuntimeConfig.Runsc.CheckpointMode = "incremental"
	_, err = NewHandler(cfg, "runsc", nil)
	require.ErrorContains(t, err, "independent read-only client")
	cfg.RuntimeConfig.Runsc.CheckpointRORoot = ""
	_, err = NewHandler(cfg, "runsc", nil)
	require.ErrorContains(t, err, "checkpoint_ro_root")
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

type mappedRestoreClient struct {
	filestoreRestoreClient
	image string
}

func (c *mappedRestoreClient) Restore(_ context.Context, _ StartArgs, image string) error {
	c.image = image
	return nil
}

func TestMappedRestoreAndGenerationState(t *testing.T) {
	// Simulate the two names with hard links after the independent-client probe.
	r := checkpointRoots{rw: t.TempDir(), ro: t.TempDir()}
	rw, ro := filepath.Join(r.rw, "G1"), filepath.Join(r.ro, "G1")
	manifest := `{"filestores":[{"file":"filestore-0","size_bytes":0}]}`
	writeFilestoreFixture(t, rw, manifest)
	require.NoError(t, os.MkdirAll(filepath.Join(ro, filestoreDirectoryName), 0700))
	for _, name := range []string{checkpointImageName, "filestores/filestore-0", "filestores/filestores.json", checkpointPagesName, "incremental.json"} {
		var data []byte
		if name == "filestores/filestores.json" {
			data = []byte(manifest)
		} else if name == "incremental.json" {
			data = []byte(`{"generation":"parent","memory":{"mainBytes":0}}`)
		}
		require.NoError(t, os.WriteFile(filepath.Join(rw, name), data, 0600))
		require.NoError(t, os.Link(filepath.Join(rw, name), filepath.Join(ro, name)))
	}
	for _, dir := range []string{rw, ro} {
		read, err := r.restoreDir(dir)
		require.NoError(t, err)
		require.Equal(t, ro, read)
	}
	replaced := r
	replaced.roDev = ^uint64(0)
	_, err := replaced.restoreDir(rw)
	require.ErrorContains(t, err, "mount changed")
	root := t.TempDir()
	mock := &mappedRestoreClient{}
	h := Handler{checkpointRoots: r, runsc: mock, filestoreDir: root, ociLoader: staticOciLoader{bundlePath: root, spec: &runtimecore.Spec{Root: &runtimecore.Root{Path: root}}}}
	require.NoError(t, h.Restore(context.Background(), runtimecore.StartConfig{ID: "child", CheckpointDir: rw, Network: &networkmanager.NetResource{}}))
	require.Equal(t, filepath.Join(ro, checkpointImageName), mock.image)
	require.Equal(t, filepath.Join(ro, filestoreDirectoryName), mock.created.FilestoreAdoptDir)
	c := NewClientWithOptions("runsc", root, Options{checkpointRoots: r, FilestoreDir: root, IncrementalFilestores: true})
	require.NoError(t, c.createGenerationState("child", mock.created.FilestoreAdoptDir))
	state := c.generationState("child")
	origin, err := os.ReadFile(filepath.Join(state, "origin"))
	require.NoError(t, err)
	require.Equal(t, filepath.Join(rw, filestoreDirectoryName), string(origin))
	dir, err := memoryParentDir(state)
	require.NoError(t, err)
	require.Equal(t, rw, dir)
	receipt, pages, err := openCompleteMemoryParent(dir)
	require.NoError(t, err)
	require.NotNil(t, pages)
	defer pages.Close()
	require.Equal(t, "parent", receipt.Generation)
	require.Equal(t, filepath.Join(rw, checkpointPagesName), pages.Name())
	require.ErrorContains(t, c.captureGeneration(context.Background(), "child", t.TempDir(), nil), "checkpoint_rw_root")
	require.NoError(t, os.Remove(filepath.Join(ro, checkpointPagesName)))
	_, err = r.restoreDir(rw)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, os.WriteFile(filepath.Join(ro, checkpointPagesName), nil, 0600))
	_, err = r.restoreDir(rw)
	require.ErrorContains(t, err, "views disagree")
	require.NoError(t, os.Remove(filepath.Join(ro, checkpointPagesName)))
	require.NoError(t, os.Symlink(filepath.Join(rw, checkpointPagesName), filepath.Join(ro, checkpointPagesName)))
	_, err = r.restoreDir(rw)
	require.ErrorIs(t, err, unix.ELOOP)
}

func TestFreshGenerationRejectsChangedCheckpointMount(t *testing.T) {
	roots := checkpointRoots{rw: t.TempDir(), ro: t.TempDir(), rwDev: ^uint64(0)}
	dest := filepath.Join(roots.rw, "G0")
	require.NoError(t, os.Mkdir(dest, 0700))
	c := NewClientWithOptions("runsc", t.TempDir(), Options{
		FilestoreDir: t.TempDir(), IncrementalFilestores: true, checkpointRoots: roots,
	})
	require.NoError(t, c.createGenerationState("fresh", ""))
	require.ErrorContains(t, c.captureGeneration(t.Context(), "fresh", dest, nil), "mount changed")
	require.NoFileExists(t, filepath.Join(c.generationState("fresh"), "latest.json"))
}
