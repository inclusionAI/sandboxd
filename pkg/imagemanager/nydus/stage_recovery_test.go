// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package nydus

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/stretchr/testify/require"
)

func TestRepairCachedBootstrapAfterRestart(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "daemon")
	reader := filepath.Join(root, "reader")
	id, _, err := v1.SHA256(strings.NewReader("cached"))
	require.NoError(t, err)
	ref := "registry.example/team/app@sha256:" + strings.Repeat("a", 64)
	fetches := 0
	newClient := func() *RegistryClient {
		return &RegistryClient{
			fetchImageFn: func(_ context.Context, image, _ string, _ bool) (v1.Image, error) {
				require.Equal(t, ref, image)
				fetches++
				return empty.Image, nil
			},
			isNydusImageFn: func(v1.Image) (bool, error) { return true, nil },
			extractBootstrapFn: func(_ context.Context, _ v1.Image, dst string) (string, error) {
				require.NoError(t, os.MkdirAll(dst, 0700))
				writeV5Bootstrap(t, dst, id.Hex)
				return bootstrapOutputPath(dst), nil
			},
		}
	}
	path, _, _, err := newClient().FetchAndExtractBootstrapWithImageConfig(t.Context(), ref, dir, "")
	require.NoError(t, err)
	require.NoError(t, os.Link(path, reader))
	require.NoError(t, os.WriteFile(path, []byte("truncated"), 0600))
	for range 3 {
		require.NoError(t, os.RemoveAll(dir))
		c := newClient()
		p, _, _, err := c.FetchAndExtractBootstrapWithImageConfig(t.Context(), ref, dir, "")
		require.NoError(t, err)
		require.NoError(t, os.Mkdir(filepath.Join(dir, "blobs"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "blobs", id.Hex), []byte("cached"), 0400))
		require.NoError(t, c.StageNydusBlobs(t.Context(), ref, dir, ""))
		_, err = bootstrapBlobIDs(p)
		require.NoError(t, err)
		require.Equal(t, 2, fetches)
	}
	// The original inode is never rewritten, including one still used by a reader.
	data, err := os.ReadFile(reader)
	require.NoError(t, err)
	require.Equal(t, "truncated", string(data))
}

func TestBrokenBootstrapRetryIsBounded(t *testing.T) {
	dir := t.TempDir()
	path := bootstrapOutputPath(dir)
	ref := "registry.example/team/app@sha256:" + strings.Repeat("a", 64)
	fetches := 0
	c := &RegistryClient{
		fetchImageFn: func(context.Context, string, string, bool) (v1.Image, error) {
			fetches++
			return empty.Image, nil
		},
		isNydusImageFn: func(v1.Image) (bool, error) { return true, nil },
		extractBootstrapFn: func(context.Context, v1.Image, string) (string, error) {
			return path, os.WriteFile(path, []byte("bad"), 0600)
		},
	}
	require.NoError(t, os.WriteFile(path, []byte("bad"), 0600))
	require.Error(t, c.StageNydusBlobs(t.Context(), ref, dir, ""))
	require.Equal(t, 1, fetches)
	r := c.getBootstrapCache().rootForOutput(dir)
	key := bootstrapCacheKey(ref)
	for _, p := range []string{r.cachePath(key), r.envPath(key), r.processPath(key)} {
		require.NoFileExists(t, p)
	}
	// A symlink is unsafe, not a cache miss. Never follow it or refetch.
	require.NoError(t, os.Symlink(filepath.Join(dir, "unrelated"), path))
	require.Error(t, c.StageNydusBlobs(t.Context(), ref, dir, ""))
	require.Equal(t, 1, fetches)
}

func TestBootstrapDiscardKeepsNewGeneration(t *testing.T) {
	root := t.TempDir()
	dir, other := filepath.Join(root, "bad"), filepath.Join(root, "other")
	ref := "registry.example/team/app@sha256:" + strings.Repeat("a", 64)
	c := newBootstrapCache()
	writeBootstrapForTest(t, dir, "bad")
	healthy := writeBootstrapForTest(t, other, "healthy")
	require.NoError(t, c.Store(ref, other, healthy, nil, testImageProcess))
	require.NoError(t, c.discardBootstrap(ref, dir))
	path, _, _, hit, err := c.Link(ref, dir)
	require.NoError(t, err)
	require.True(t, hit)
	require.True(t, sameFile(path, healthy))
}
