// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"archive/zip"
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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRepo = "registry.example:5000/team/runtime"

var testJob = job{source: testRepo + "@sha256:" + strings.Repeat("a", 64), target: testRepo + ":v1"}

func TestQueueConfig(t *testing.T) {
	q, err := New(Config{})
	require.NoError(t, err)
	require.Nil(t, q)
	q.Enqueue(testJob.source, testJob.target)
	q.Close()

	for _, endpoint := range []string{"", "tcp://localhost:9094", "https://user:pass@host", "http://host?key=value"} {
		_, err := New(Config{Enabled: true, BuildkitEndpoint: endpoint, BuildkitTokenFile: "/token"})
		require.Error(t, err)
	}
	_, err = New(Config{Enabled: true, BuildkitEndpoint: "https://builder.test"})
	require.Error(t, err)
}

func newTestQueue(t *testing.T, handler http.HandlerFunc) *Queue {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	q, err := New(Config{
		Enabled:           true,
		BuildkitEndpoint:  server.URL + "/api/",
		BuildkitTokenFile: filepath.Join(t.TempDir(), "token"),
	})
	require.NoError(t, err)
	t.Cleanup(q.Close)
	return q
}

func waitForSubmission(t *testing.T, q *Queue, j job) time.Time {
	t.Helper()
	var until time.Time
	require.Eventually(t, func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		until, _ = q.recent.Peek(j)
		return !until.IsZero()
	}, 3*time.Second, time.Millisecond)
	return until
}

func TestQueueSubmitsPinnedDockerfileAndReloadsToken(t *testing.T) {
	var calls atomic.Int32
	q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		assert.Equal(t, "/api/v1/builds", r.URL.Path)
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, fmt.Sprintf("Bearer token-%d", n), r.Header.Get("Authorization"))
		assert.Equal(t, fmt.Sprintf("%s:v%d", testRepo, n), r.FormValue("image"))
		assert.Equal(t, "nydus", r.FormValue("image_type"))
		assert.Equal(t, "false", r.FormValue("sync"))
		file, header, err := r.FormFile("file")
		if !assert.NoError(t, err) {
			return
		}
		defer file.Close()
		archive, err := zip.NewReader(file, header.Size)
		if !assert.NoError(t, err) || !assert.Len(t, archive.File, 1) {
			return
		}
		assert.Equal(t, "Dockerfile", archive.File[0].Name)
		dockerfile, err := archive.File[0].Open()
		if !assert.NoError(t, err) {
			return
		}
		defer dockerfile.Close()
		data, err := io.ReadAll(dockerfile)
		assert.NoError(t, err)
		assert.Equal(t, "FROM "+testJob.source+"\nLABEL "+SourceLabel+"=sha256:"+strings.Repeat("a", 64)+"\n", string(data))
		w.WriteHeader(http.StatusAccepted)
	})
	for n := 1; n <= 2; n++ {
		j := job{source: testJob.source, target: fmt.Sprintf("%s:v%d", testRepo, n)}
		require.NoError(t, os.WriteFile(q.tokenFile, []byte(fmt.Sprintf("token-%d\n", n)), 0600))
		q.Enqueue(j.source, j.target)
		until := waitForSubmission(t, q, j)
		require.Greater(t, time.Until(until), time.Minute)
		q.Enqueue(j.source, j.target)
	}
	q.Close()
	require.EqualValues(t, 2, calls.Load())
}

func TestQueueDeduplicatesAndClosesWhileBusy(t *testing.T) {
	started := make(chan struct{}, 1)
	q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-time.After(4 * time.Second):
			t.Error("conversion request was not canceled")
		}
	})
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("submission did not start")
	}
	var callers sync.WaitGroup
	for range 50 {
		callers.Go(func() { q.Enqueue(testJob.source, testJob.target) })
	}
	callers.Wait()
	require.Empty(t, q.jobs)
	for i := range cap(q.jobs) + 1 {
		q.Enqueue(testJob.source, fmt.Sprintf("%s:test-%d", testRepo, i))
	}
	require.Len(t, q.jobs, cap(q.jobs))
	q.Close()
	require.Empty(t, started)
}

func TestQueueRejectsRedirectAndBacksOff(t *testing.T) {
	var calls atomic.Int32
	q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	require.Error(t, q.submit(testJob)) // Missing token file.
	require.Zero(t, calls.Load())
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target)
	until := waitForSubmission(t, q, testJob)
	require.Positive(t, time.Until(until))
	require.Less(t, time.Until(until), time.Minute)
	q.Enqueue(testJob.source, testJob.target)
	q.Close()
	require.EqualValues(t, 1, calls.Load())
}

func TestQueueSkipsUnsafeReferences(t *testing.T) {
	q := newTestQueue(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected submission") })
	q.Enqueue(testJob.target, testJob.target)
	q.Enqueue(testJob.source+"\nRUN false", testJob.target)
	q.Enqueue(testJob.source, "registry.example:5000/another/runtime:v1")
	q.Enqueue(testJob.source, testJob.target+NydusSuffix)
	q.Enqueue(testJob.source, testRepo+":"+strings.Repeat("b", 128))
	q.Close()
	require.Empty(t, q.pending)
	require.Zero(t, q.recent.Len())
}
