// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

func TestRestoreManifestBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, firecrackerCheckpointManifestName)
	const valid = `{"version":2,"snapshot_type":"Full","memory_size":1048576}`
	good := filepath.Join(dir, "good")
	require.NoError(t, os.WriteFile(good, []byte(valid), 0600))
	for _, create := range []func() error{
		func() error { return os.Symlink(good, path) },
		func() error { return syscall.Mkfifo(path, 0600) },
		func() error { return os.Mkdir(path, 0700) },
		func() error {
			if err := os.WriteFile(path, nil, 0600); err != nil {
				return err
			}
			return os.Truncate(path, maxManifestBytes+1)
		},
	} {
		require.NoError(t, create())
		_, err := readFirecrackerCheckpointManifest(t.Context(), dir)
		require.Error(t, err)
		require.Empty(t, manifestReaders)
		require.NoError(t, os.Remove(path))
	}
	// Grow a real file after fstat, before consuming the open FD.
	f, err := os.Open(good)
	require.NoError(t, err)
	defer f.Close()
	info, err := f.Stat()
	require.NoError(t, err)
	require.Less(t, info.Size(), int64(maxManifestBytes))
	require.NoError(t, os.Truncate(good, 2*maxManifestBytes))
	_, err = decodeCheckpointManifest(t.Context(), f)
	require.ErrorContains(t, err, "exceeds")
	pos, err := f.Seek(0, 1)
	require.NoError(t, err)
	require.Equal(t, int64(maxManifestBytes+1), pos)
	require.NoError(t, os.WriteFile(path, []byte(valid), 0600))
	_, err = readFirecrackerCheckpointManifest(t.Context(), dir)
	require.NoError(t, err)
}

func TestRestoreManifestQueuedCancellation(t *testing.T) {
	original := manifestReaders
	defer func() { manifestReaders = original }()
	synctest.Test(t, func(t *testing.T) {
		manifestReaders = make(chan struct{}, 1)
		manifestReaders <- struct{}{}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 8)
		for range cap(done) {
			go func() { _, err := readFirecrackerCheckpointManifest(ctx, ""); done <- err }()
		}
		synctest.Wait()
		require.Empty(t, done)
		cancel()
		for range cap(done) {
			require.ErrorIs(t, <-done, context.Canceled)
		}
		<-manifestReaders
		require.Empty(t, manifestReaders)
	})
}

type cancelOverlayWriter struct {
	cancel context.CancelFunc
	bytes  int
}

func (w *cancelOverlayWriter) Write(b []byte) (int, error) {
	w.bytes += len(b)
	w.cancel()
	return len(b), nil
}

func TestRestoreOverlayCopyAdmission(t *testing.T) {
	original, slots := cloneFileIoctl, restoreOverlayCopies
	defer func() { cloneFileIoctl, restoreOverlayCopies = original, slots }()
	for _, errno := range []error{syscall.EXDEV, syscall.EOPNOTSUPP} {
		t.Run(errno.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const size = 8 << 20
				dir := t.TempDir()
				src := filepath.Join(dir, "input")
				require.NoError(t, os.WriteFile(src, []byte("overlay"), 0600))
				require.NoError(t, os.Truncate(src, size))
				attempted := make(chan struct{}, 4)
				cloneFileIoctl = func(*os.File, *os.File) error { attempted <- struct{}{}; return errno }
				restoreOverlayCopies = make(chan struct{}, 1)
				restoreOverlayCopies <- struct{}{}
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan error, 4)
				dst := func(i int) string { return filepath.Join(dir, fmt.Sprint(i)) }
				require.ErrorContains(t, cloneRestoreOverlay(ctx, src, dst(0), size-1), "disk budget")
				require.NoFileExists(t, dst(0))
				require.Empty(t, attempted)
				for i := range cap(done) {
					go func() { done <- cloneRestoreOverlay(ctx, src, dst(i), size) }()
				}
				for range cap(done) {
					<-attempted
				}
				synctest.Wait()
				require.Empty(t, done)
				for i := range cap(done) {
					info, err := os.Stat(dst(i))
					require.NoError(t, err)
					require.Zero(t, info.Size())
				}
				cancel()
				for range cap(done) {
					require.ErrorIs(t, <-done, context.Canceled)
				}
				for i := range cap(done) {
					require.NoFileExists(t, dst(i))
				}
				<-restoreOverlayCopies
				require.NoError(t, cloneRestoreOverlay(t.Context(), src, dst(0), size))
				require.Empty(t, restoreOverlayCopies)
				requireSameContent(t, src, dst(0))
				f, err := os.Open(src)
				require.NoError(t, err)
				defer f.Close()
				ctx, cancel = context.WithCancel(t.Context())
				w := &cancelOverlayWriter{cancel: cancel}
				require.ErrorIs(t, copyRestoreOverlay(ctx, w, f, size), context.Canceled)
				require.Equal(t, 256<<10, w.bytes)
				cloneFileIoctl = func(*os.File, *os.File) error { return syscall.EIO }
				require.ErrorIs(t, cloneRestoreOverlay(t.Context(), src, dst(1), size), syscall.EIO)
				require.NoFileExists(t, dst(1))
			})
		})
	}
}
