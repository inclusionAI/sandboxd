// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package nydus

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func writeV5Bootstrap(t *testing.T, dir, id string) {
	t.Helper()
	buf := make([]byte, 8192+72)
	le := binary.LittleEndian
	le.PutUint32(buf, 0x52414653)
	le.PutUint32(buf[4:], 0x500)
	le.PutUint32(buf[8:], 8192)
	le.PutUint64(buf[48:], 8192)
	le.PutUint32(buf[64:], 72)
	copy(buf[8192+8:], id)
	require.NoError(t, os.WriteFile(bootstrapOutputPath(dir), buf, 0600))
}

func testStageStatfs(_ string, fs *unix.Statfs_t) error {
	*fs = unix.Statfs_t{Blocks: 100, Bavail: 12, Bsize: 4096}
	return nil
}

func TestStageNydusBlobRepair(t *testing.T) {
	dir := t.TempDir()
	blob := static.NewLayer([]byte("payload"), MediaTypeNydusBlob)
	id, err := blob.Digest()
	require.NoError(t, err)
	writeV5Bootstrap(t, dir, id.Hex)
	img, err := mutate.Append(empty.Image, mutate.Addendum{Layer: blob}, mutate.Addendum{
		Layer:       static.NewLayer([]byte("bootstrap"), "application/vnd.oci.image.layer.v1.tar"),
		Annotations: map[string]string{LayerAnnotationNydusBootstrap: "true"},
	})
	require.NoError(t, err)
	digest, err := img.Digest()
	require.NoError(t, err)
	client := &RegistryClient{stageStatfsFn: testStageStatfs}
	fetch := func(context.Context, string, string, bool) (v1.Image, error) { return img, nil }
	stage := func() error {
		return client.StageNydusBlobs(t.Context(), "registry.example/app@"+digest.String(), dir, "")
	}
	client.fetchImageFn = fetch
	require.NoError(t, stage())
	client.fetchImageFn = nil
	require.NoError(t, stage(), "intact blobs work offline")
	path := filepath.Join(dir, "blobs", id.Hex)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.WriteFile(path, []byte("corrupt"), 0400))
	require.Error(t, stage(), "corrupt blobs cannot be used offline")
	client.fetchImageFn = fetch
	require.NoError(t, stage())
	require.NoError(t, verifyLocalBlob(t.Context(), path, id))
}
