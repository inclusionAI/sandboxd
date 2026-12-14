// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/oci"
	"github.com/stretchr/testify/require"
)

func TestResolveRootfsLazyConversion(t *testing.T) {
	blobs := map[string]string{}
	manifest := func(annotation, config string) string {
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(config)))
		blobs["/v2/team/image/blobs/"+digest] = config
		raw := fmt.Sprintf(manifestFormat, annotation)
		raw = strings.Replace(raw, "sha256:"+strings.Repeat("a", 64), digest, 1)
		return strings.Replace(raw, `"size":2`, fmt.Sprintf(`"size":%d`, len(config)), 1)
	}
	reference := func(manifest string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifest))) }
	ordinary := manifest("", `{}`)
	moved := manifest("", `{"config":{"Env":["VERSION=2"]}}`)
	onBuild := manifest("", `{"config":{"OnBuild":["RUN echo prebuild"]}}`)
	converted := manifest(nydusAnnotation, fmt.Sprintf(`{"config":{"Labels":{%q:%q}}}`, conversion.SourceLabel, reference(ordinary)))
	legacy := manifest(nydusAnnotation, `{}`)
	var ready atomic.Bool
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			return
		}
		if data, ok := blobs[r.URL.Path]; ok {
			io.WriteString(w, data)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		tag := strings.TrimPrefix(r.URL.Path, "/v2/team/image/manifests/")
		switch tag {
		case "direct", "ready_nydus_v3", "moved_nydus_v3":
			io.WriteString(w, converted)
		case "legacy_nydus_v3":
			io.WriteString(w, legacy)
		case "moved":
			io.WriteString(w, moved)
		case "onbuild":
			io.WriteString(w, onBuild)
		case "ambiguous_nydus_v3":
			http.NotFound(w, r)
		case "denied_nydus_v3":
			w.WriteHeader(http.StatusForbidden)
		case "v1_nydus_v3":
			if ready.Load() {
				io.WriteString(w, converted)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`)
		case "v1", "denied", "occupied", "occupied_nydus_v3", "ready", "legacy", "ambiguous":
			io.WriteString(w, ordinary)
		default:
			t.Errorf("unexpected manifest %s", tag)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer registry.Close()
	host := strings.TrimPrefix(registry.URL, "http://")
	repo := host + "/team/image"
	originalRef := repo + "@" + reference(ordinary)
	nydusRef := repo + "@" + reference(converted)

	calls := make(chan string, 8)
	builder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- r.FormValue("image")
		// Hold the build open until the queue is closed. The next create
		// must still be able to observe the published sibling.
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			t.Error("rootfs waited for BuildKit")
		}
	}))
	defer builder.Close()
	token := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(token, []byte("test"), 0600))
	queue, err := conversion.New(conversion.Config{Enabled: true, BuildkitEndpoint: builder.URL, BuildkitTokenFile: token})
	require.NoError(t, err)
	defer queue.Close()
	client, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
	require.NoError(t, err)
	mgr, err := oci.NewManager(t.TempDir(), "", client)
	require.NoError(t, err)
	defer mgr.Close()
	worker, err := NewHttpWorker(&HttpWorkerConfig{
		OCIManager: mgr, NydusClient: nydus.NewRegistryClientFromShared(client),
		NydusSuffix: conversion.NydusSuffix, Conversion: queue,
	})
	require.NoError(t, err)
	defer worker.Close()
	service := NewSharedOCIService(worker)
	check := func(image string, want RootfsPlan) {
		t.Helper()
		got, err := service.ResolveRootfs(context.Background(), image)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	check(originalRef, RootfsPlan{ImageURL: originalRef})
	check(repo+":direct", RootfsPlan{ImageURL: nydusRef})
	check(repo+":ready", RootfsPlan{ImageURL: nydusRef, FallbackOCI: originalRef})
	check(repo+":legacy", RootfsPlan{ImageURL: repo + "@" + reference(legacy), FallbackOCI: originalRef})
	check(repo+":moved", RootfsPlan{ImageURL: repo + "@" + reference(moved)})
	check(repo+":onbuild", RootfsPlan{ImageURL: repo + "@" + reference(onBuild)})
	check(repo+":ambiguous", RootfsPlan{ImageURL: originalRef})
	check(repo+":denied", RootfsPlan{ImageURL: originalRef})
	check(repo+":occupied", RootfsPlan{ImageURL: originalRef})
	check(repo+":v1", RootfsPlan{ImageURL: originalRef})
	select {
	case target := <-calls:
		require.Equal(t, repo+":v1", target)
	case <-time.After(3 * time.Second):
		t.Fatal("missing conversion request")
	}
	ready.Store(true)
	check(repo+":v1", RootfsPlan{ImageURL: nydusRef, FallbackOCI: originalRef})
}
