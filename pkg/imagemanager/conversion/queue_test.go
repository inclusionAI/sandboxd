// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"archive/zip"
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

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/stretchr/testify/require"
)

func TestAsyncConversion(t *testing.T) {
	const repo = "registry.example/team/app"
	digest := "sha256:" + strings.Repeat("1", 64)
	source, target := repo+"@"+digest, repo+":v1"
	requests, accept := make(chan *http.Request), make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseMultipartForm(1 << 20)
		select {
		case requests <- r:
		case <-r.Context().Done():
			return
		}
		select {
		case <-accept:
			w.WriteHeader(http.StatusAccepted)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	next := func() *http.Request {
		select {
		case r := <-requests:
			return r
		case <-time.After(2 * time.Second):
			t.Fatal("missing BuildKit submission")
			return nil
		}
	}
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("first\n"), 0600))
	resolve := func(context.Context, name.Tag, string) (v1.Hash, error) { return v1.NewHash(digest) }
	q, err := New(Config{Enabled: true, BuildkitEndpoint: srv.URL, BuildkitTokenFile: path}, resolve)
	require.NoError(t, err)
	t.Cleanup(q.Close)
	miss := func(tag string) *transport.Error {
		req := httptest.NewRequest(http.MethodGet, "https://registry.example/v2/team/app/manifests/"+tag+NydusSuffix, nil)
		return &transport.Error{StatusCode: 404, Request: req, Errors: []transport.Diagnostic{{Code: transport.ManifestUnknownErrorCode}}}
	}
	foreign := miss("v1")
	foreign.Request.URL.Host = "another.example"
	q.EnqueueMissing(target, foreign)
	q.EnqueueMissing(source, miss("v1"))
	q.EnqueueMissing(target, miss("v2"))
	q.EnqueueMissing(target, context.DeadlineExceeded)
	q.mu.Lock()
	unexpected := len(q.pending) + q.recent.Len()
	q.mu.Unlock()
	require.Zero(t, unexpected)
	q.EnqueueMissing(target, miss("v1"))
	r := next()
	require.Equal(t, "POST /v1/builds", r.Method+" "+r.URL.Path)
	require.Equal(t, "Bearer first", r.Header.Get("Authorization"))
	require.Equal(t, "nydus", r.FormValue("image_type"))
	require.Equal(t, "false", r.FormValue("sync"))
	require.Equal(t, "default_mode", r.FormValue("mode"))
	require.Equal(t, target, r.FormValue("image"))
	f, info, err := r.FormFile("file")
	require.NoError(t, err)
	defer f.Close()
	z, err := zip.NewReader(f, info.Size)
	require.NoError(t, err)
	in, err := z.Open("Dockerfile")
	require.NoError(t, err)
	defer in.Close()
	data, err := io.ReadAll(in)
	require.NoError(t, err)
	require.Equal(t, "FROM "+source+"\nLABEL "+SourceLabel+"="+digest+"\n", string(data))
	for range 100 {
		q.EnqueueMissing(target, miss("v1"))
	}
	require.Empty(t, q.jobs)
	require.NoError(t, os.WriteFile(path, []byte("rotated"), 0600))
	q.EnqueueMissing(repo+":v2", miss("v2"))
	accept <- struct{}{}
	require.Equal(t, "Bearer rotated", next().Header.Get("Authorization"))
	q.EnqueueMissing(target, miss("v1"))
	require.Empty(t, q.jobs)

	// The second request is still blocked. Overflow must not stall startup.
	for i := range 65 {
		version := "queued-" + strconv.Itoa(i)
		q.EnqueueMissing(repo+":"+version, miss(version))
	}
	require.Len(t, q.jobs, 64)
	q.Close()
}
