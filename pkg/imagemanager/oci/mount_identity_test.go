// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/require"

	"github.com/inclusionAI/sandboxd/internal/testregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

func TestRecoverMountWithOCIIdentity(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	const image = "example.com/fixture:latest"
	layer := filepath.Join(m.layersDir, "fixture", "fs")
	extra := filepath.Join(m.chainsDir, "repeat", "fs")
	mount := filepath.Join(m.mountsDir, "fixture", "merged")
	for _, path := range []string{layer, extra, mount} {
		require.NoError(t, os.MkdirAll(path, 0755))
	}
	require.NoError(t, m.store.putLayer(&LayerRecord{Digest: "storage:layer", Path: layer}))
	require.NoError(t, m.store.putChain(&ChainRecord{ChainID: "storage:copy", Path: extra}))

	// A newer writer can reserve the same layer twice and a separate copy.
	// The public ancestry and the release keys must survive independently.
	var txn OciMountTxnRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"layer_digests":["storage:layer","storage:layer"],"chain_ids":["storage:copy"],
		"oci_identity":{"layer_digests":["sha256:blob","sha256:blob"],"chain_ids":["sha256:first","sha256:second"]},
		"image_process":{"cwd":"/work"},"env":["A=1"]
	}`), &txn))
	txn.ImageURL, txn.MountID, txn.MountPath = image, "fixture", mount
	txn.LowerDirs = []string{extra, layer}
	require.NoError(t, m.store.putMountTxn(&txn))
	m.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{mount: {Root: "/", FSType: "overlay", VFSOptions: "ro,lowerdir=" + extra + ":" + layer}}, true, nil
	}
	require.NoError(t, m.reconcileState())
	pending, err := m.store.getMountTxn(image)
	require.NoError(t, err)
	require.Nil(t, pending)
	rec, err := m.store.getMount(image)
	require.NoError(t, err)
	require.NotNil(t, rec)
	require.NotNil(t, rec.ImageProcess)
	require.Equal(t, "/work", rec.ImageProcess.Cwd)
	require.Equal(t, []string{"A=1"}, rec.Env)
	require.Equal(t, txn.LayerDigests, rec.LayerDigests)
	require.Equal(t, txn.ChainIDs, rec.ChainIDs)
	details, err := m.ListMountedDetails()
	require.NoError(t, err)
	require.Len(t, details, 1)
	require.Equal(t, []string{"sha256:blob", "sha256:blob"}, details[0].LayerDigests)
	require.Equal(t, []string{"sha256:first", "sha256:second"}, details[0].ChainIDs)
	require.Nil(t, details[0].Identity)
	require.Nil(t, details[0].Env)
	require.Nil(t, details[0].ImageProcess)
	checkRefs := func(layers, chains int) {
		t.Helper()
		l, err := m.store.getLayer("storage:layer")
		require.NoError(t, err)
		require.NotNil(t, l)
		require.Equal(t, layers, l.RefCount)
		c, err := m.store.getChain("storage:copy")
		require.NoError(t, err)
		require.NotNil(t, c)
		require.Equal(t, chains, c.RefCount)
	}
	checkRefs(2, 1)
	require.NoError(t, m.UnmountImage(image))
	checkRefs(0, 0)
}

func TestImageProcessBackfillPreservesMountIdentity(t *testing.T) {
	registry := testregistry.New(t, "layer")
	registry.Unblock()
	m := newTestManager(t)
	defer m.store.close()
	var err error
	m.registry, err = imageregistry.NewClient("")
	require.NoError(t, err)
	var rec OciMountRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"layer_digests":["storage:layer"],
		"oci_identity":{"layer_digests":["sha256:blob"],"chain_ids":["sha256:chain"]}
	}`), &rec))
	rec.ImageURL = registry.ImageURL
	require.NoError(t, m.store.putMount(&rec))
	require.NotNil(t, rec.Identity)
	m.setContainer(rec.ImageURL, &ContainerInfo{ImageURL: rec.ImageURL, LayerDigests: rec.LayerDigests})
	_, err = m.ImageProcessWithContext(t.Context(), rec.ImageURL)
	require.NoError(t, err)
	saved, err := m.store.getMount(rec.ImageURL)
	require.NoError(t, err)
	require.NotNil(t, saved)
	require.NotNil(t, saved.ImageProcess)
	require.Equal(t, rec.LayerDigests, saved.LayerDigests)
	require.Equal(t, rec.Identity, saved.Identity)
}
