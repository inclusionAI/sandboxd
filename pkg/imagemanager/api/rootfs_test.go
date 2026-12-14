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
	legacy := manifest(nydusAnnotation, `{}`)
	var movedReady atomic.Bool
	var racingReads atomic.Int32
	var ready atomic.Bool
	var burstReads atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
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
		case "direct", "ready_nydus_v3", "burst_nydus_v3":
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
		case "v1", "invalid", "denied", "occupied", "occupied_nydus_v3", "ready", "legacy", "ambiguous":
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
		if r.FormValue("image") == repo+":moved" {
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
