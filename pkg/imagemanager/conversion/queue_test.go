// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/stretchr/testify/require"
)

func TestAsyncConversion(t *testing.T) {
	const repo = "registry.example/team/app"
	digest := "sha256:" + strings.Repeat("1", 64)
	source, target := repo+"@"+digest, repo+":v1"
	type submission struct{ method, path, auth, contentType, body string }
	requests, accept := make(chan submission), make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read conversion request: %v", err)
			return
		}
		select {
		case requests <- submission{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(body)}:
		case <-r.Context().Done():
			return
		}
		select {
		case <-accept:
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{"id":"task-1","status":"queued"}`)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	next := func() submission {
		select {
		case r := <-requests:
			return r
		case <-time.After(2 * time.Second):
			t.Fatal("missing BuildKit submission")
			return submission{}
		}
	}
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("first\n"), 0600))
	q, err := New(Config{Enabled: true, BuildkitEndpoint: srv.URL + "/prefix", BuildkitTokenFile: path})
	require.NoError(t, err)
	q.client.Timeout = 0 // Keep the second request blocked until Close, even on slow builders.
	t.Cleanup(q.Close)
	miss := func(tag string) *transport.Error {
		req := httptest.NewRequest(http.MethodGet, "https://registry.example/v2/team/app/manifests/"+tag+NydusSuffix, nil)
		return &transport.Error{StatusCode: 404, Request: req, Errors: []transport.Diagnostic{{Code: transport.ManifestUnknownErrorCode}}}
	}
	foreign := miss("v1")
	foreign.Request.URL.Host = "another.example"
	q.EnqueueMissing(target, foreign)
	ambiguous := miss("v1")
	ambiguous.Errors = nil
	q.EnqueueMissing(target, ambiguous)
	mixed := miss("v1")
	mixed.Errors = append(mixed.Errors, transport.Diagnostic{Code: transport.DeniedErrorCode})
	q.EnqueueMissing(target, mixed)
	q.EnqueueMissing(source, miss("v1"))
	q.EnqueueMissing(target, miss("v2"))
	q.EnqueueMissing(target, context.DeadlineExceeded)
	q.mu.Lock()
	unexpected := len(q.pending) + q.recent.Len()
	q.mu.Unlock()
	require.Zero(t, unexpected)
	q.EnqueueMissing(target, miss("v1"))
	r := next()
	require.Equal(t, "POST /prefix/v1/conversions", r.method+" "+r.path)
	require.Equal(t, "Bearer first", r.auth)
	require.Equal(t, "application/json", r.contentType)
	require.JSONEq(t, `{"image":"registry.example/team/app:v1","image_type":"nydus"}`, r.body)
	for range 100 {
		q.EnqueueMissing(target, miss("v1"))
	}
	require.Empty(t, q.jobs)
	require.NoError(t, os.WriteFile(path, []byte("rotated"), 0600))
	q.EnqueueMissing(repo+":v2", miss("v2"))
	accept <- struct{}{}
	require.Equal(t, "Bearer rotated", next().auth)
	q.EnqueueMissing(target, miss("v1"))
	require.Empty(t, q.jobs)

	// The second request is still blocked. Overflow must not stall startup.
	require.Equal(t, 4096, cap(q.jobs))
	for i := range cap(q.jobs) + 1 {
		version := "queued-" + strconv.Itoa(i)
		q.EnqueueMissing(repo+":"+version, miss(version))
	}
	require.Len(t, q.jobs, 4096)
	q.mu.Lock()
	dropped := q.pending[repo+":queued-4096"]
	q.mu.Unlock()
	require.False(t, dropped, "a full queue must not prevent a later retry")
	q.Close()
}

func TestConversionSubmissionFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("secret"), 0600))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/conversions" {
			t.Errorf("unexpected fallback request to %s", r.URL.Path)
		}
		http.Error(w, "busy", http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	q, err := New(Config{Enabled: true, BuildkitEndpoint: srv.URL, BuildkitTokenFile: path})
	require.NoError(t, err)
	t.Cleanup(q.Close)
	require.ErrorContains(t, q.submit("registry.example/team/app:v1"), "HTTP 429")
}
