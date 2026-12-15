// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"archive/tar"
	"bytes"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/require"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager"
)

func TestRootfsAndVolumeShareImageMount(t *testing.T) {
	if os.Getenv("SANDBOXD_MANAGED_REGISTRY_TEST") != "1" {
		t.Skip("run make managed-registry-test")
	}
	registryServer := httptest.NewServer(registry.New())
	defer registryServer.Close()
	host := strings.TrimPrefix(registryServer.URL, "http://")
	tag, err := name.NewTag(host+"/team/shared:v1", name.Insecure)
	require.NoError(t, err)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	const content = "still mounted"
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "witness", Mode: 0644, Size: int64(len(content))}))
	_, err = tw.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
	})
	require.NoError(t, err)
	img, err := mutate.AppendLayers(empty.Image, layer, layer)
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))

	mod, err := imagemanager.NewModule(imagemanager.Config{
		Root: t.TempDir(), DisableCgroup: true,
		OSSTemplate: "../../configs/oss.json", NydusTemplate: "../../configs/registry.json",
		OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json",
		RegistrySchemes: map[string]string{host: "http"}, NydusSuffix: "_nydus_v3",
	})
	require.NoError(t, err)
	defer mod.Stop()
	for _, order := range [][2]string{{"root", "volume"}, {"volume", "root"}} {
		t.Run(order[0]+"-first", func(t *testing.T) {
			m := newFSManager(mod.Service())
			defer m.Shutdown()
			root := fsTestStartRequest("root")
			root.Rootfs.Source = &runtime.RootfsConfig_ImageUrl{ImageUrl: tag.Name()}
			root.Mounts = nil
			volume := fsTestStartRequest("volume")
			volume.Rootfs = &runtime.RootfsConfig{
				Type:   runtime.RootfsSrcType_LOCAL,
				Source: &runtime.RootfsConfig_Path{Path: t.TempDir()},
			}
			volume.Mounts[0].Source = &runtime.Mount_ImageUrl{ImageUrl: tag.Name()}

			preparedRoot, err := m.Prepare(t.Context(), root)
			require.NoError(t, err)
			require.NoError(t, m.Commit(root.SandboxID, preparedRoot))
			preparedVolume, err := m.Prepare(t.Context(), volume)
			require.NoError(t, err)
			require.NoError(t, m.Commit(volume.SandboxID, preparedVolume))
			require.Equal(t, preparedRoot.RootfsPath(), preparedVolume.Mounts()[0].GetHostPath())

			witness := filepath.Join(preparedRoot.RootfsPath(), "witness")
			require.FileExists(t, witness)
			require.NoError(t, m.Release(order[0]))
			data, err := os.ReadFile(witness)
			require.NoError(t, err, "first release detached the other sandbox's mount")
			require.Equal(t, content, string(data))
			require.NoError(t, m.Release(order[1]))
			_, err = os.Stat(witness)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
