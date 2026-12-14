// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/distillfs"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/oci"
	"github.com/stretchr/testify/require"
)

// Signal when a follower has joined the in-flight call and is selecting
// on cancellation. This avoids sleeps and depends on no scheduling order.
type probeFollower struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *probeFollower) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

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
	refreshed := manifest(nydusAnnotation, fmt.Sprintf(`{"config":{"Labels":{%q:%q}}}`, conversion.SourceLabel, reference(moved)))
	invalid := manifest(nydusAnnotation, fmt.Sprintf(`{"config":{"Labels":{%q:"sha256:invalid"}}}`, conversion.SourceLabel))
	artifact := strings.Replace(converted, `"schemaVersion":2`, `"schemaVersion":2,"artifactType":"application/vnd.test.v1"`, 1)
	falseMarker := strings.Replace(converted, `"true"`, `"false"`, 1)
	legacy := manifest(nydusAnnotation, `{}`)
	var movedReady atomic.Bool
	var racingReads atomic.Int32
	var ready atomic.Bool
	var burstReads atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var mixedReads atomic.Int32
	mixedEntered, mixedRelease := make(chan struct{}), make(chan struct{})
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
		case "mixed":
			if mixedReads.Add(1) == 1 {
				close(mixedEntered)
				select {
				case <-r.Context().Done():
					return
				case <-mixedRelease:
				}
			}
			io.WriteString(w, ordinary)
		case "burst":
			if burstReads.Add(1) == 1 {
				close(entered)
				select {
				case <-r.Context().Done():
					return
				case <-release:
				}
			}
			io.WriteString(w, ordinary)
		case "moved_nydus_v3":
			if movedReady.Load() {
				io.WriteString(w, refreshed)
			} else {
				io.WriteString(w, converted)
			}
		case "invalid_nydus_v3":
			io.WriteString(w, invalid)
		case "racing":
			if racingReads.Add(1) == 1 {
				io.WriteString(w, ordinary)
			} else {
				io.WriteString(w, moved)
			}
		case "racing_nydus_v3":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`)
		case "direct", "ready_nydus_v3", "burst_nydus_v3", "ready_custom":
			io.WriteString(w, converted)
		case "legacy_nydus_v3":
			io.WriteString(w, legacy)
		case "moved", "artifact", "false", "malformed", "proxy":
			io.WriteString(w, moved)
		case "artifact_nydus_v3":
			io.WriteString(w, artifact)
		case "malformed_nydus_v3":
			io.WriteString(w, strings.Replace(converted, `"mediaType":"application/vnd.oci.image.config.v1+json",`, "", 1))
		case "false_nydus_v3":
			io.WriteString(w, falseMarker)
		case "proxy_nydus_v3":
			io.WriteString(w, converted)
		case "onbuild":
			io.WriteString(w, onBuild)
		case "ambiguous_nydus_v3":
			http.NotFound(w, r)
		case "denied_nydus_v3":
			w.WriteHeader(http.StatusForbidden)
		case "v1_nydus_v3", "mixed_nydus_v3", "volume_nydus_v3":
			if ready.Load() {
				io.WriteString(w, converted)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`)
		case "volume", "v1", "invalid", "denied", "occupied", "occupied_nydus_v3", "ready", "legacy", "ambiguous":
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
		if r.Method == http.MethodGet {
			io.WriteString(w, "[]")
			return
		}
		calls <- r.FormValue("image")
		if r.FormValue("image") != repo+":v1" {
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"id":"moved","status":"queued"}`)
			return
		}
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
	t.Run("do not overwrite an artifact or a false bootstrap marker", func(t *testing.T) {
		for _, key := range []string{"artifact", "false", "malformed"} {
			tag, err := name.NewTag(repo + ":" + key)
			require.NoError(t, err)
			result, err := worker.resolveTag(t.Context(), tag)
			require.NoError(t, err)
			require.Equal(t, RootfsPlan{ImageURL: repo + "@" + reference(moved)}, result.plan)
			require.False(t, result.convert)
			allowed, err := conversionStillNeeded(t.Context(), worker.nydusClient, tag, result.plan.ImageURL)
			require.NoError(t, err)
			require.False(t, allowed)
		}
	})
	t.Run("proxy with matching stale pair cannot select the old source", func(t *testing.T) {
		var requests atomic.Int32
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if data, ok := blobs[r.URL.Path]; ok {
				io.WriteString(w, data)
				return
			}
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			if strings.HasSuffix(r.URL.Path, "/proxy") {
				io.WriteString(w, ordinary)
			} else if strings.HasSuffix(r.URL.Path, conversion.NydusSuffix) {
				io.WriteString(w, converted)
			}
		}))
		defer proxy.Close()
		cfg := filepath.Join(t.TempDir(), "proxy.json")
		require.NoError(t, os.WriteFile(cfg, []byte(fmt.Sprintf(`{"registry":{"proxy":{"url":%q}}}`, proxy.URL)), 0600))
		overlay, err := oci.NewManager(t.TempDir(), cfg, client)
		require.NoError(t, err)
		defer overlay.Close()
		require.Equal(t, proxy.URL, overlay.RegistryProxyURL())
		reader, err := NewHttpWorker(&HttpWorkerConfig{OCIManager: overlay, NydusClient: worker.nydusClient, NydusSuffix: conversion.NydusSuffix})
		require.NoError(t, err)
		defer reader.Close()
		plan, err := reader.ResolveReadOnly(t.Context(), repo+":proxy")
		require.NoError(t, err)
		require.Equal(t, RootfsPlan{ImageURL: repo + "@" + reference(moved)}, plan)
		require.Zero(t, requests.Load())
	})
	t.Run("custom suffix resolves to a physical key without enabling writes", func(t *testing.T) {
		reader, err := NewHttpWorker(&HttpWorkerConfig{OCIManager: mgr, NydusClient: worker.nydusClient, NydusSuffix: "_custom"})
		require.NoError(t, err)
		defer reader.Close()
		root, err := reader.ResolveRootfs(t.Context(), repo+":ready")
		require.NoError(t, err)
		require.Equal(t, RootfsPlan{ImageURL: nydusRef, FallbackOCI: originalRef}, root)
		volume, err := reader.ResolveReadOnly(t.Context(), repo+":ready_custom")
		require.NoError(t, err)
		require.Equal(t, root.ImageURL, volume.ImageURL)
		require.Empty(t, volume.FallbackOCI)
	})
	t.Run("submission disabled still validates siblings", func(t *testing.T) {
		reader, err := NewHttpWorker(&HttpWorkerConfig{
			OCIManager: mgr, NydusClient: nydus.NewRegistryClientFromShared(client),
			NydusSuffix: conversion.NydusSuffix,
		})
		require.NoError(t, err)
		defer reader.Close()
		for _, tc := range []struct {
			tag  string
			want RootfsPlan
		}{
			{"moved", RootfsPlan{ImageURL: repo + "@" + reference(moved)}},
			{"ready", RootfsPlan{ImageURL: nydusRef, FallbackOCI: originalRef}},
			{"v1", RootfsPlan{ImageURL: originalRef}},
		} {
			got, err := reader.ResolveRootfs(t.Context(), repo+":"+tc.tag)
			require.NoError(t, err)
			require.Equal(t, tc.want, got, tc.tag)
		}
	})
	t.Run("concurrent creates share one probe and wait independently", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		const followers = 12
		outcomes := make(chan error, followers+1)
		resolve := func(ctx context.Context) {
			plan, err := service.ResolveRootfs(ctx, repo+":burst")
			if err == nil && plan.ImageURL != nydusRef {
				err = fmt.Errorf("unexpected root %v", plan)
			}
			outcomes <- err
		}
		go resolve(ctx)
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("registry probe never started")
		}
		for i := range followers {
			followerCtx, stop := context.WithCancel(ctx)
			defer stop()
			follower := &probeFollower{Context: followerCtx, waiting: make(chan struct{})}
			go resolve(follower)
			select {
			case <-follower.waiting:
			case <-ctx.Done():
				t.Fatal("follower never joined")
			}
			if i == 0 {
				stop()
				require.ErrorIs(t, <-outcomes, context.Canceled)
			}
		}
		close(release)
		for range followers {
			require.NoError(t, <-outcomes)
		}
		require.EqualValues(t, 1, burstReads.Load())
	})
	t.Run("read-only probes do not submit or suppress a concurrent root conversion", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		for _, tc := range []struct {
			tag  string
			want RootfsPlan
		}{
			{"volume", RootfsPlan{ImageURL: originalRef}},
			{"moved", RootfsPlan{ImageURL: repo + "@" + reference(moved)}},
			{"ready", RootfsPlan{ImageURL: nydusRef, FallbackOCI: originalRef}},
			{"ready_nydus_v3", RootfsPlan{ImageURL: nydusRef}},
		} {
			plan, err := service.ResolveReadOnly(ctx, repo+":"+tc.tag)
			require.NoError(t, err)
			require.Equal(t, tc.want, plan)
		}
		// A read-only leader holds the shared registry probe open.
		results := make(chan error, 2)
		go func() { _, err := service.ResolveReadOnly(ctx, repo+":mixed"); results <- err }()
		select {
		case <-mixedEntered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		follower := &probeFollower{Context: ctx, waiting: make(chan struct{})}
		go func() { _, err := service.ResolveRootfs(follower, repo+":mixed"); results <- err }()
		select {
		case <-follower.waiting:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		close(mixedRelease)
		for range 2 {
			require.NoError(t, <-results)
		}
		select {
		case target := <-calls:
			require.Equal(t, repo+":mixed", target)
		case <-ctx.Done():
			t.Fatal("read-only leader suppressed a root conversion")
		}
		// One shared source probe plus one pre-submit validation.
		require.EqualValues(t, 2, mixedReads.Load())
	})
	check(repo+":ready_nydus_v3", RootfsPlan{ImageURL: nydusRef})
	check(originalRef, RootfsPlan{ImageURL: originalRef})
	check(repo+":direct", RootfsPlan{ImageURL: nydusRef})
	check(repo+":ready", RootfsPlan{ImageURL: nydusRef, FallbackOCI: originalRef})
	check(repo+":legacy", RootfsPlan{ImageURL: repo + "@" + reference(legacy), FallbackOCI: originalRef})
	// The queued source changes on its second lookup and must never be published.
	check(repo+":racing", RootfsPlan{ImageURL: originalRef})
	check(repo+":invalid", RootfsPlan{ImageURL: originalRef})
	check(repo+":moved", RootfsPlan{ImageURL: repo + "@" + reference(moved)})
	check(repo+":onbuild", RootfsPlan{ImageURL: repo + "@" + reference(onBuild)})
	check(repo+":ambiguous", RootfsPlan{ImageURL: originalRef})
	check(repo+":denied", RootfsPlan{ImageURL: originalRef})
	check(repo+":occupied", RootfsPlan{ImageURL: originalRef})
	check(repo+":v1", RootfsPlan{ImageURL: originalRef})
	for _, want := range []string{repo + ":moved", repo + ":v1"} {
		select {
		case target := <-calls:
			require.Equal(t, want, target)
		case <-time.After(3 * time.Second):
			t.Fatal("missing conversion request")
		}
	}
	require.EqualValues(t, 2, racingReads.Load())
	movedReady.Store(true)
	check(repo+":moved", RootfsPlan{ImageURL: repo + "@" + reference(refreshed), FallbackOCI: repo + "@" + reference(moved)})
	ready.Store(true)
	check(repo+":v1", RootfsPlan{ImageURL: nydusRef, FallbackOCI: originalRef})
}

func TestPersistedNydusDigestSurvivesRegistryOutage(t *testing.T) {
	root := t.TempDir()
	db := filepath.Join(root, "records.db")
	ref := "registry.example/team/app@sha256:" + strings.Repeat("a", 64)
	previous, err := NewHttpWorker(&HttpWorkerConfig{DBPath: db})
	require.NoError(t, err)
	previous.recordMount(ref, "nydus", ref, "/rootfs")
	previous.Close()

	// No Registry client backend is usable on restart. A failed daemon start
	// must still report its real failure instead of trying to extract Nydus as OCI.
	manager := newMockManager()
	unavailable := errors.New("daemon recovery failed")
	manager.createDaemonFunc = func(opt *distillfs.DaemonCreateOpt) error {
		require.Equal(t, ref, opt.ImageURL)
		return unavailable
	}
	ociManager, err := oci.NewManager(t.TempDir(), "")
	require.NoError(t, err)
	defer ociManager.Close()
	worker, err := NewHttpWorker(&HttpWorkerConfig{DBPath: db, Manager: manager, OCIManager: ociManager, NydusClient: &nydus.RegistryClient{}})
	require.NoError(t, err)
	defer worker.Close()
	_, err = worker.MountOCI(t.Context(), &OCIMountRequest{ImageURL: ref})
	require.ErrorIs(t, err, unavailable)
}

func TestUnmountFailureKeepsRecordForRetry(t *testing.T) {
	ociManager, err := oci.NewManager(t.TempDir(), "")
	require.NoError(t, err)
	defer ociManager.Close()
	worker, err := NewHttpWorker(&HttpWorkerConfig{DBPath: filepath.Join(t.TempDir(), "records.db"), Manager: newMockManager(), OCIManager: ociManager})
	require.NoError(t, err)
	defer worker.Close()
	const ref = "registry.example/team/app:v1"
	worker.recordMount(ref, "nydus", ref+conversion.NydusSuffix, "/rootfs")
	require.Error(t, worker.UnmountOCI(&OCIUmountRequest{ImageURL: ref}))
	record, err := worker.mountStore.Get(ref)
	require.NoError(t, err)
	require.NotNil(t, record)
	require.Equal(t, ref+conversion.NydusSuffix, record.NydusImageURL)
}

// A tag can change into a multi-platform index after a job has been queued.
// Both the initial decision and the last origin check must guard the whole tag.
func TestResolveRootfsPlatformAndIndexes(t *testing.T) {
	reg := httptest.NewServer(registry.New())
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")
	tag, err := name.NewTag(host+"/team/app:v1", name.Insecure)
	require.NoError(t, err)
	target, err := name.NewTag(tag.Name()+conversion.NydusSuffix, name.Insecure)
	require.NoError(t, err)
	client, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
	require.NoError(t, err)
	mgr, err := oci.NewManager(t.TempDir(), "", client)
	require.NoError(t, err)
	defer mgr.Close()
	images := nydus.NewRegistryClientFromShared(client)
	worker, err := NewHttpWorker(&HttpWorkerConfig{OCIManager: mgr, NydusClient: images, NydusSuffix: conversion.NydusSuffix})
	require.NoError(t, err)
	defer worker.Close()

	amd := v1.Platform{OS: "linux", Architecture: "amd64"}
	arm := v1.Platform{OS: "linux", Architecture: "arm64"}
	image := func(p v1.Platform, converted bool, origin string) v1.Image {
		t.Helper()
		cf := &v1.ConfigFile{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant}
		if origin != "" {
			cf.Config.Labels = map[string]string{conversion.SourceLabel: origin}
		}
		img, err := mutate.ConfigFile(empty.Image, cf)
		require.NoError(t, err)
		if converted {
			img, err = mutate.Append(img, mutate.Addendum{Layer: static.NewLayer([]byte("bootstrap"), types.OCILayer), Annotations: map[string]string{nydus.LayerAnnotationNydusBootstrap: "true"}})
			require.NoError(t, err)
		}
		return img
	}
	index := func(mt types.MediaType, x86, arm64 v1.Image) v1.ImageIndex {
		idx := mutate.AppendManifests(empty.Index,
			mutate.IndexAddendum{Add: x86, Descriptor: v1.Descriptor{Platform: &amd}},
			mutate.IndexAddendum{Add: arm64, Descriptor: v1.Descriptor{Platform: &arm}})
		return mutate.IndexMediaType(idx, mt)
	}
	source := image(amd, false, "")
	digest, err := source.Digest()
	require.NoError(t, err)
	original := tag.Context().Digest(digest.String()).Name()
	require.NoError(t, remote.Write(tag, source))
	check := func(t *testing.T, convert bool) {
		t.Helper()
		result, err := worker.resolveTag(t.Context(), tag)
		require.NoError(t, err)
		require.Equal(t, RootfsPlan{ImageURL: original}, result.plan)
		require.Equal(t, convert, result.convert)
		permitted, err := conversionStillNeeded(t.Context(), images, tag, original)
		require.NoError(t, err)
		require.Equal(t, convert, permitted)
	}
	stale := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		title    string
		platform v1.Platform
		origin   string
	}{
		{"unmarked different architecture", arm, ""},
		{"matching label different architecture", arm, digest.String()},
		{"stale label different architecture", arm, stale},
		{"different OS", v1.Platform{OS: "windows", Architecture: "amd64"}, ""},
		{"different variant", v1.Platform{OS: "linux", Architecture: "amd64", Variant: "v3"}, ""},
		{"unknown platform", v1.Platform{}, ""},
	} {
		t.Run(tc.title, func(t *testing.T) {
			require.NoError(t, remote.Write(target, image(tc.platform, true, tc.origin)))
			check(t, false)
		})
	}
	staleImage := image(amd, true, stale)
	for _, mt := range []types.MediaType{types.OCIImageIndex, types.DockerManifestList} {
		t.Run(string(mt), func(t *testing.T) {
			require.NoError(t, remote.Write(tag, source))
			require.NoError(t, remote.Write(target, staleImage))
			check(t, true)
			require.NoError(t, remote.WriteIndex(target, index(mt, staleImage, image(arm, true, stale))))
			check(t, false)
			require.NoError(t, remote.Write(target, staleImage))
			require.NoError(t, remote.WriteIndex(tag, index(mt, source, image(arm, false, ""))))
			check(t, false)
		})
	}
}
