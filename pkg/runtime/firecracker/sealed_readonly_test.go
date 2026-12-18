// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSealedReadonlyViewKeepsPrivatePinAfterPublicReplacement(t *testing.T) {
	dir := t.TempDir()
	pub := filepath.Join(dir, "public-memory")
	private := filepath.Join(dir, "vm-1234")
	require.NoError(t, os.MkdirAll(filepath.Join(private, "base"), 0700))
	pin := filepath.Join(private, "base", "memory")
	require.NoError(t, os.WriteFile(pub, []byte("old"), 0600))
	source, err := openSealedSource(pub)
	require.NoError(t, err)
	defer source.Close()
	require.NoError(t, os.Link(pub, pin))
	require.NoError(t, os.Remove(pub))
	require.NoError(t, os.WriteFile(pub, []byte("new"), 0600))
	root, err := os.Open(dir)
	require.NoError(t, err)
	defer root.Close()

	view, err := openSealedMemoryView(source, private, root, 3)
	require.NoError(t, err)
	defer view.Close()
	require.Equal(t, pin, view.Name())
	// A write-open probe on a writable client fails closed and preserves all bytes.
	require.ErrorContains(t, verifySealedReadOnlyAccess(root, view), "is writable")
	contents, err := os.ReadFile(pin)
	require.NoError(t, err)
	require.Equal(t, "old", string(contents))
	info, err := view.Stat()
	require.NoError(t, err)
	original, err := source.Stat()
	require.NoError(t, err)
	require.True(t, os.SameFile(original, info))
	_, err = openSealedMemoryView(source, private, root, 4)
	require.Error(t, err)

	// A writable pin replaced with another file of equal size is rejected.
	require.NoError(t, os.Rename(pub, pin))
	_, err = openSealedMemoryView(source, private, root, 3)
	require.Error(t, err)
}

func TestSealedReadonlyViewRejectsWrongDirectoryInodeAndSymlink(t *testing.T) {
	rw, ro := t.TempDir(), t.TempDir()
	key := "vm-4567"
	private := filepath.Join(rw, key)
	rel := filepath.Join(key, "base", "memory")
	src := filepath.Join(rw, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(src), 0700))
	require.NoError(t, os.WriteFile(src, []byte("ram"), 0600))
	source, err := openSealedSource(src)
	require.NoError(t, err)
	defer source.Close()
	root, err := os.Open(ro)
	require.NoError(t, err)
	defer root.Close()
	_, err = openSealedMemoryView(source, private, root, 3)
	require.Error(t, err) // different volume or scratch path lacks the fresh attempt

	dst := filepath.Join(ro, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0700))
	require.NoError(t, os.WriteFile(dst, []byte("ram"), 0600))
	_, err = openSealedMemoryView(source, private, root, 3)
	require.Error(t, err)
	require.NoError(t, os.Remove(dst))
	require.NoError(t, os.Symlink(src, dst))
	_, err = openSealedMemoryView(source, private, root, 3)
	require.Error(t, err)
}

func TestSealedReadonlyScratchRequiresIndependentClient(t *testing.T) {
	// A bind remounted ro retains the original st_dev.
	_, err := openReadonlyScratch(t.TempDir(), t.TempDir())
	require.ErrorContains(t, err, "independent read-only client")
	require.ErrorContains(t, checkSealedClientMounts(51, 51), "independent read-only client")
	require.NoError(t, checkSealedClientMounts(52, 51))
}

func TestVerifySealedRAMMappingBeforeResume(t *testing.T) {
	first := filepath.Join(t.TempDir(), "memory")
	file, err := os.Create(first)
	require.NoError(t, err)
	defer file.Close()
	require.NoError(t, file.Truncate(4096))
	var expected unix.Stat_t
	require.NoError(t, unix.Fstat(int(file.Fd()), &expected))
	require.Error(t, verifySealedFileMapping(os.Getpid(), &expected, "rw-p", "RAM"))
	m, err := unix.Mmap(int(file.Fd()), 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
	require.NoError(t, err)
	defer unix.Munmap(m)
	require.NoError(t, verifySealedFileMapping(os.Getpid(), &expected, "rw-p", "RAM"))
	expected.Ino++
	require.Error(t, verifySealedFileMapping(os.Getpid(), &expected, "rw-p", "RAM"))
}

func TestSealedReadonlyWriteProbeRequiresEROFS(t *testing.T) {
	require.NoError(t, sealedWriteProbeError(unix.EROFS))
	for _, err := range []error{unix.EACCES, unix.EPERM, unix.ENOENT} {
		require.ErrorIs(t, sealedWriteProbeError(err), err)
	}
}

func TestSealedReadonlyConfig(t *testing.T) {
	var cfg config.Config
	require.NoError(t, validateSealedConfig(cfg.RuntimeConfig.Firecracker, config.RuntimeNameFirecracker))
	scratch, ro := t.TempDir(), t.TempDir()
	require.NoError(t, os.Chmod(scratch, 0700))
	helper := filepath.Join(t.TempDir(), "checkpoint.py")
	require.NoError(t, os.WriteFile(helper, nil, 0600))
	input := fmt.Sprintf(`[plugin.runtime.firecracker]
checkpoint_mode = "incremental"
writable_io_engine = "Async"
writable_cache_type = "Writeback"
sealed_checkpoint_helper = %q
sealed_checkpoint_scratch = %q
sealed_checkpoint_readonly_scratch = %q
`, helper, scratch, ro)
	require.NoError(t, toml.Unmarshal([]byte(input), &cfg))
	fc := cfg.RuntimeConfig.Firecracker
	require.Equal(t, ro, fc.SealedCheckpointReadonlyScratch)
	require.ErrorContains(t, validateSealedConfig(fc, config.RuntimeNameFirecracker), "independent read-only client")
	fc.SealedCheckpointReadonlyScratch = ""
	require.NoError(t, validateSealedConfig(fc, config.RuntimeNameFirecracker))
	fc.SealedCheckpointReadonlyScratch = "relative"
	require.ErrorContains(t, validateSealedConfig(fc, config.RuntimeNameFirecracker), "absolute sealed checkpoint path")
}

func TestSealedSingleMountUsesPrivateBase(t *testing.T) {
	h := &Handler{sealedScratch: t.TempDir()}
	storage, public := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(storage, "sealed-owner"), []byte(h.sealedScratch+"\n0123456789abcdef0123456789abcdef"), 0600))
	private, err := h.sealedPrivateDir(storage)
	require.NoError(t, err)
	base := filepath.Join(private, "base")
	require.NoError(t, os.MkdirAll(base, 0700))
	for _, name := range []string{"vmstate", "memory"} {
		path := filepath.Join(public, name)
		require.NoError(t, os.WriteFile(path, []byte(name), 0600))
		require.NoError(t, os.Link(path, filepath.Join(base, name)))
	}
	files, err := h.linkSealedFiles(firecrackerCheckpointFiles{
		State: filepath.Join(public, "vmstate"), Memory: filepath.Join(public, "memory"),
	}, storage, t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(public))
	require.Equal(t, filepath.Join(base, "vmstate"), files.State)
	require.Equal(t, filepath.Join(base, "memory"), files.Memory)
	for _, path := range []string{files.State, files.Memory} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, filepath.Base(path), string(data))
	}
	instance := &firecrackerInstance{}
	adoptCheckpointMemory(instance, files.Memory, true)
	require.Equal(t, files.Memory, instance.snapshot().BaseMemoryPath)
}
