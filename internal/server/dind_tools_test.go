// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/stretchr/testify/require"
)

func writeDinDTestTools(t *testing.T, dir, bridge string) {
	t.Helper()
	var sums strings.Builder
	for _, name := range []string{"akernel-image-bridge", "start-docker", "containerd.toml", "daemon.json"} {
		data := []byte(name)
		if name == "akernel-image-bridge" {
			data = []byte(bridge)
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0755))
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0644))
}

func TestDinDToolsRestoreIdentity(t *testing.T) {
	dir, checkpoint := t.TempDir(), t.TempDir()
	h := &sandboxService{}
	h.config.RootDir = t.TempDir()
	h.config.DinD = &config.DinDConfig{ToolsDir: dir, AllowedTenants: []string{"trusted"}}
	configureDinD(&h.config)
	admit := func(cp string) (*managedRecord, error) {
		return h.configureManagedRuntime(&runtime.StartRequest{
			Runtime: "runsc", WritableLayerLimitBytes: 8 << 30, ExtraConfig: `{"dind":true,"dockerStorageMB":4096}`, Labels: map[string]string{"adx.tenant_id": "trusted"},
		}, cp)
	}
	writeDinDTestTools(t, dir, "bridge A")
	original, err := admit("")
	require.NoError(t, err)
	data := fmt.Sprintf(`{"version":1,"images":{},"tenant_id":"trusted","profile":"@dind","profile_digest":%q}`, original.ProfileDigest)
	require.NoError(t, os.WriteFile(filepath.Join(checkpoint, extraImagesFile), []byte(data), 0600))

	bridge := filepath.Join(dir, "akernel-image-bridge")
	require.NoError(t, os.WriteFile(bridge, []byte("bridge B"), 0755))
	_, err = admit(checkpoint)
	require.ErrorContains(t, err, "SHA256SUMS")

	// A valid replacement bundle can create new guests, but cannot restore A.
	writeDinDTestTools(t, dir, "bridge B")
	other, err := admit(checkpoint)
	require.NoError(t, err)
	require.NotEqual(t, original.ProfileDigest, other.ProfileDigest)
	_, err = h.prepareManagedRuntime(t.Context(), other, checkpoint)
	require.ErrorContains(t, err, "invalid extra image metadata")
	require.NoDirExists(t, h.config.ManagedRuntimeRoot)

	writeDinDTestTools(t, dir, "bridge A")
	same, err := admit(checkpoint)
	require.NoError(t, err)
	require.Equal(t, original.ProfileDigest, same.ProfileDigest)
	require.NoError(t, os.Rename(bridge, bridge+".moved"))
	_, err = admit(checkpoint)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, os.Symlink(bridge+".moved", bridge))
	_, err = admit("")
	require.ErrorContains(t, err, "invalid DinD tool")
}

func TestDinDToolsDirectorySeparation(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "tools")
	require.NoError(t, os.Mkdir(dir, 0755))
	writeDinDTestTools(t, dir, "bridge")
	alias := filepath.Join(parent, "alias")
	require.NoError(t, os.Symlink(dir, alias))
	for _, root := range []string{dir, parent, filepath.Join(dir, "private"), filepath.Join(alias, "collections")} {
		_, err := verifyDinDTools(dir, root)
		require.ErrorContains(t, err, "must not overlap", root)
	}
	_, err := verifyDinDTools(dir, dir+"-state")
	require.NoError(t, err)
}

func TestDinDStorage(t *testing.T) {
	h := &sandboxService{}
	h.config.RootDir = t.TempDir()
	h.config.DinD = &config.DinDConfig{AllowedTenants: []string{"trusted"}}
	configureDinD(&h.config)
	request := func(extra string) *runtime.StartRequest {
		return &runtime.StartRequest{
			Runtime: "runsc", WritableLayerLimitBytes: 56 << 30,
			ExtraConfig: extra, Labels: map[string]string{"adx.tenant_id": "trusted"},
		}
	}

	const extra = `{"dind":true,"dockerStorageMB":49152,"custom":9007199254740993,"fileBackedTmpfsMounts":[{"target":"/data","sizeMB":512}]}`
	req := request(extra)
	record, err := h.configureManagedRuntime(req, "")
	require.NoError(t, err)
	require.Equal(t, uint64(56<<30), req.WritableLayerLimitBytes)
	require.Contains(t, req.ExtraConfig, `"custom":9007199254740993`)
	require.JSONEq(t, `{"dind":true,"dockerStorageMB":49152,"custom":9007199254740993,"fileBackedTmpfsMounts":[{"target":"/data","sizeMB":512},{"target":"/var/lib/akernel-image-snapshots","sizeMB":49152}]}`, req.ExtraConfig)
	require.Zero(t, h.config.ManagedRuntimeProfiles[dindCollection].WritableMB)

	checkpoint := t.TempDir()
	other := request(strings.Replace(extra, "49152", "32768", 1))
	changed, err := h.configureManagedRuntime(other, checkpoint)
	require.NoError(t, err)
	require.NotEqual(t, record.ProfileDigest, changed.ProfileDigest)
	data := fmt.Sprintf(`{"version":1,"images":{},"tenant_id":"trusted","profile":"@dind","profile_digest":%q}`, record.ProfileDigest)
	require.NoError(t, os.WriteFile(filepath.Join(checkpoint, extraImagesFile), []byte(data), 0600))
	_, err = h.prepareManagedRuntime(t.Context(), changed, checkpoint)
	require.ErrorContains(t, err, "invalid extra image metadata")

	for _, invalid := range []string{
		`{"dind":true}`, `{"dockerStorageMB":1024}`, `{"dind":false,"dockerStorageMB":1}`,
		`{"dind":true,"dockerStorageMB":null}`, `{"dind":true,"dockerStorageMB":0}`,
		`{"dind":true,"dockerStorageMB":-1}`, `{"dind":true,"dockerStorageMB":1.5}`,
		`{"dind":true,"dockerStorageMB":"4096"}`, `{"dind":true,"dockerStorageMB":57344}`,
		`{"dind":true,"dockerStorageMB":17592186044416}`,
		`{"dind":true,"dockerStorageMB":1024,"fileBackedTmpfsMounts":{}}`,
	} {
		_, err := h.configureManagedRuntime(request(invalid), "")
		require.Error(t, err, invalid)
	}
}
