// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"archive/tar"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/distillfs"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/oci"
)

// Run in an isolated mount namespace with FUSE and overlayfs enabled.
func TestStagedNydusIntegration(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_STAGED_NYDUS_INTEGRATION") != "1" {
		t.Skip("requires local distill_fs, nydus-image and mount privileges")
	}
	require.NotEmpty(t, os.Getenv("DISTILL_FS_BINARY"))
	require.NotEmpty(t, os.Getenv("NYDUS_IMAGE_BINARY"))
	t.Run("first read with registry offline", func(t *testing.T) { verifyStagedRoot(t, false, "") })
	t.Run("unavailable blob falls back before start", func(t *testing.T) { verifyStagedRoot(t, true, "") })
	t.Run("legacy lazy mount survives policy upgrade", func(t *testing.T) { verifyStagedRoot(t, false, "staging") })
	t.Run("legacy lazy mount survives suffix removal", func(t *testing.T) { verifyStagedRoot(t, false, "suffix") })
}

func verifyStagedRoot(t *testing.T, denyBlob bool, legacy string) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	dir := t.TempDir()
	const payload = "read-after-registry-shutdown"
	src := filepath.Join(dir, "src")
	require.NoError(t, os.Mkdir(src, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(src, "offline"), []byte(payload), 0644))
	outputs := filepath.Join(dir, "artifacts")
	require.NoError(t, os.Mkdir(outputs, 0700))
	bootstrap := filepath.Join(dir, "bootstrap")
	cmd := exec.CommandContext(ctx, os.Getenv("NYDUS_IMAGE_BINARY"), "create", "--fs-version", "5", "--blob-dir", outputs, "--bootstrap", bootstrap, src)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	files, err := os.ReadDir(outputs)
	require.NoError(t, err)
	require.Len(t, files, 1)
	blob, err := os.ReadFile(filepath.Join(outputs, files[0].Name()))
	require.NoError(t, err)
	boot, err := os.ReadFile(bootstrap)
	require.NoError(t, err)
	fileLayer := func(path string, data []byte) v1.Layer {
		t.Helper()
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: path, Mode: 0644, Size: int64(len(data))}))
		_, err := tw.Write(data)
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		layer, err := tarball.LayerFromReader(bytes.NewReader(buf.Bytes()))
		require.NoError(t, err)
		return layer
	}
	source, err := mutate.AppendLayers(empty.Image, fileLayer("offline", []byte(payload)))
	require.NoError(t, err)
	sibling, err := mutate.Append(empty.Image,
		mutate.Addendum{Layer: static.NewLayer(blob, nydus.MediaTypeNydusBlob), Annotations: map[string]string{nydus.LayerAnnotationNydusBlob: "true"}},
		mutate.Addendum{Layer: fileLayer(nydus.BootstrapFileNameInLayer, boot), Annotations: map[string]string{nydus.LayerAnnotationNydusBootstrap: "true"}})
	require.NoError(t, err)
	var reads atomic.Int32
	storage := registry.New()
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/sha256:"+files[0].Name()) {
			reads.Add(1)
			if denyBlob {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		storage.ServeHTTP(w, r)
	}))
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")
	tag, err := name.NewTag(host+"/dev/example:v1", name.Insecure)
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, source))
	ntag, err := name.NewTag(tag.Name()+conversion.NydusSuffix, name.Insecure)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ntag, sibling))
	client, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
	require.NoError(t, err)
	nydusClient := nydus.NewRegistryClientFromShared(client)
	cfg := filepath.Join(dir, "empty.json")
	require.NoError(t, os.WriteFile(cfg, []byte("{}"), 0600))
	registryCfg := filepath.Join(dir, "registry.json")
	require.NoError(t, os.WriteFile(registryCfg, []byte(`{"type":"registry","registry":{"scheme":"http","blob_url_scheme":"http","connect_timeout":5,"timeout":10}}`), 0600))
	manager, err := distillfs.NewManager(&distillfs.ManagerConfig{
		Context: ctx, Root: filepath.Join(dir, "data"), BinPath: os.Getenv("DISTILL_FS_BINARY"),
		OSSCfgPath: cfg, NydusCfgPath: registryCfg, OSSAuthsPath: cfg, RegistryAuthsPath: cfg,
		DisableCgroup: true, NydusClient: nydusClient, StageNydusBlobs: true,
	})
	require.NoError(t, err)
	ociMgr, err := oci.NewManager(t.TempDir(), "", client)
	require.NoError(t, err)
	defer ociMgr.Close()
	workerConfig := &api.HttpWorkerConfig{
		Manager: manager, OCIManager: ociMgr, NydusClient: nydusClient,
		NydusSuffix: conversion.NydusSuffix, DBPath: filepath.Join(dir, "mounts.db"),
	}
	if legacy != "" {
		verifyLegacyMount(t, workerConfig, tag.Name(), ntag.Name(), payload, legacy == "suffix")
		return
	}
	worker, err := api.NewHttpWorker(workerConfig)
	require.NoError(t, err)
	defer worker.Close()
	fs := newFSManager(api.NewSharedOCIService(worker))
	req := fsTestStartRequest("stage")
	req.Rootfs.Source = &runtime.RootfsConfig_ImageUrl{ImageUrl: tag.Name()}
	req.Mounts = nil
	f, err := fs.Prepare(ctx, req)
	require.NoError(t, err)
	defer f.Rollback()
	require.Positive(t, reads.Load())
	expected := sibling
	if denyBlob {
		expected = source
	}
	digest, err := expected.Digest()
	require.NoError(t, err)
	require.Equal(t, tag.Context().Digest(digest.String()).Name(), f.source.GetImageUrl())
	reg.Close()
	// Adopt the exact digest with no available Registry, and ensure a
	// second local owner can release it without affecting the first.
	recovered, ref, err := api.RecoveryReference(ctx, fs.oci.svc, f.source.GetImageUrl())
	require.NoError(t, err)
	response, err := fs.oci.svc.MountOCI(recovered, &api.OCIMountRequest{ImageURL: ref})
	require.NoError(t, err)
	require.Equal(t, f.RootfsPath(), response.MountPath)
	require.NoError(t, fs.oci.svc.UmountOCI(&api.OCIUmountRequest{ImageURL: ref}))
	data, err := os.ReadFile(filepath.Join(f.RootfsPath(), "offline"))
	require.NoError(t, err)
	require.Equal(t, payload, string(data))
}

// Model the old mount-store layout with an already running lazy daemon.
// Reopen the worker's state with staging enabled and require the original
// mount to survive the first of two releases.
func verifyLegacyMount(t *testing.T, cfg *api.HttpWorkerConfig, tag, physical, payload string, removeSuffix bool) {
	t.Helper()
	before, err := api.NewHttpWorker(cfg)
	require.NoError(t, err)
	info, err := before.MountNydus(&api.NydusMountRequest{ImageURL: physical})
	before.Close()
	require.NoError(t, err)
	store, err := api.OpenMountStore(cfg.DBPath)
	require.NoError(t, err)
	require.NoError(t, store.Put(tag, &api.MountRecord{ImageURL: tag, MountType: "nydus", NydusImageURL: physical, MountPoint: info.MountPoint}))
	require.NoError(t, store.Close())
	if removeSuffix {
		cfg.NydusSuffix = ""
	}
	worker, err := api.NewHttpWorker(cfg)
	require.NoError(t, err)
	defer worker.Close()
	fs := newFSManager(api.NewSharedOCIService(worker))
	source, err := proto.Marshal(rootRequest("legacy", tag).Rootfs)
	require.NoError(t, err)
	for _, id := range []string{"first", "second"} {
		require.NoError(t, fs.restoreSandbox(id, sandboxFSState{Rootfs: source, OCI: []string{tag}}, false))
		require.Equal(t, info.MountPoint, fs.sandboxRootfs[id].RootFS.Path())
		require.Equal(t, physical, fs.sandboxRootfs[id].RootFS.Config().ImageUrl)
	}
	require.NoError(t, fs.Release("first"))
	data, err := os.ReadFile(filepath.Join(info.MountPoint, "offline"))
	require.NoError(t, err)
	require.Equal(t, payload, string(data))
	require.NoError(t, fs.Release("second"))
	require.NoFileExists(t, filepath.Join(info.MountPoint, "offline"))
}
