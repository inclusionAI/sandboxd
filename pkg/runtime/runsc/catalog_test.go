// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func testCatalog(t *testing.T) *catalog {
	t.Helper()
	rw := t.TempDir()
	r := checkpointRoots{rw: rw, ro: rw}
	fd, err := openCheckpointDir(rw, &r.rwDev)
	require.NoError(t, err)
	unix.Close(fd)
	r.roDev = r.rwDev
	// Use a single data mount here. Deployment tests use independent FUSE clients.
	ctrl, err := os.MkdirTemp("/dev/shm", "catalog-")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(ctrl) })
	c, err := openCatalog(r, ctrl)
	require.NoError(t, err)
	require.NoError(t, c.initialize())
	require.NoError(t, c.initialize())
	c.namespace, err = readKey(filepath.Join(ctrl, "namespace"))
	require.NoError(t, err)
	c.node = uuid.NewString()
	return c
}

func publishFixture(t *testing.T, c *catalog, id, dest, gen string) imageRef {
	t.Helper()
	_, slot, err := c.reserve(id, false)
	require.NoError(t, err)
	writeCompletedFixture(t, c, slot, gen)
	require.NoError(t, os.Mkdir(dest, 0700))
	ref, err := c.expose(slot, dest)
	require.NoError(t, err)
	require.NoError(t, c.promote(id, ref))
	return ref
}

func TestCatalogReuseAndLastRelease(t *testing.T) {
	writer := testCatalog(t)
	reader := *writer
	reader.node = uuid.NewString()
	dest := filepath.Join(writer.roots.rw, "public")
	old := publishFixture(t, writer, "A", dest, "old")
	in, err := prepareAutomaticImage(filepath.Join(dest, checkpointImageName))
	require.NoError(t, err)
	defer in.close()
	require.NoError(t, writer.release("A"))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if n, err := writer.collect(); err != nil || n != 0 {
				t.Errorf("sweep: %d %v", n, err)
			}
		}()
	}
	require.NoError(t, reader.acquire("B", in))
	require.NoError(t, reader.acquire("C", in))
	wg.Wait()
	require.NoError(t, os.RemoveAll(dest))
	fresh := publishFixture(t, writer, "A", dest, "new")
	require.NoError(t, writer.release("A"))
	require.NoError(t, reader.release("B"))
	// Reconstruct the reader after restart and move its head, retaining origin.
	restarted := reader
	_ = publishFixture(t, &restarted, "C", dest+"-next", "next")
	n, err := writer.collect()
	require.NoError(t, err)
	require.Zero(t, n)
	got, err := os.ReadFile(filepath.Join(writer.hidden(old.Slot), "runsc", checkpointPagesName))
	require.NoError(t, err)
	require.Equal(t, "old", string(got))
	require.NoError(t, restarted.release("C"))
	n, err = writer.collect()
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.NoDirExists(t, writer.hidden(old.Slot))
	require.DirExists(t, writer.hidden(fresh.Slot))
}

func TestCatalogPendingAndCorruption(t *testing.T) {
	c := testCatalog(t)
	_, slot, err := c.reserve("A", true)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(c.hidden(slot), 0700))
	reboot := *c
	require.Error(t, reboot.release("A"))
	_, _, err = reboot.reserve("A", false)
	require.Error(t, err)
	o, retry, err := reboot.reserve("A", true)
	require.NoError(t, err)
	require.Equal(t, slot, retry)
	require.Equal(t, slot, o.Stop)
	n, err := c.collect()
	require.NoError(t, err)
	require.Zero(t, n)
	require.NoError(t, os.WriteFile(c.ownerPath("A"), []byte("{"), 0600))
	_, err = c.collect()
	require.Error(t, err)
	require.DirExists(t, c.hidden(slot))
	require.NoError(t, writeRecord(c.ownerPath("A"), o))
	require.NoError(t, writeRecord(filepath.Join(c.control, "namespace"), uuid.NewString()))
	_, err = c.collect()
	require.Error(t, err)
	require.Error(t, c.initialize())
	require.DirExists(t, c.hidden(slot))
}

func TestCatalogRejectsSubstitutedMember(t *testing.T) {
	c := testCatalog(t)
	dest := filepath.Join(c.roots.rw, "A")
	publishFixture(t, c, "A", dest, "a")
	path := filepath.Join(dest, "runsc", checkpointPagesName)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.WriteFile(path, []byte("b"), 0600))
	in, err := prepareAutomaticImage(filepath.Join(dest, checkpointImageName))
	require.NoError(t, err)
	defer in.close()
	require.Error(t, c.acquire("B", in))
	require.NoFileExists(t, c.ownerPath("B"))
}

func writeCompletedFixture(t *testing.T, c *catalog, slot, gen string) {
	t.Helper()
	dir := filepath.Join(c.hidden(slot), "runsc")
	require.NoError(t, os.MkdirAll(dir, 0700))
	for _, file := range []string{checkpointImageName, checkpointPagesMetadataName, checkpointPagesName, "filestore-0"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(gen), 0600))
	}
	require.NoError(t, writeRecord(filepath.Join(dir, "manifest.json"), map[string]any{"generation": gen, "pages_bytes": len(gen), "root": map[string]string{"file": "filestore-0"}}))
}
