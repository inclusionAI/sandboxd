// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRepo = "registry.example:5000/team/runtime"

var testJob = job{source: testRepo + "@sha256:" + strings.Repeat("a", 64), target: testRepo + ":v1"}

func needed(context.Context) (bool, error) { return true, nil }

func TestQueueConfig(t *testing.T) {
	q, err := New(Config{})
	require.NoError(t, err)
	require.Nil(t, q)
	q.Enqueue(testJob.source, testJob.target, needed)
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
	return newTestQueueWithList(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/builds" {
			io.WriteString(w, "[]")
			return
		}
		handler(w, r)
	})
}
func newTestQueueWithList(t *testing.T, handler http.HandlerFunc) *Queue {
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
		state, _ := q.recent.Peek(j)
		until = state.until
		return !until.IsZero() && !q.pending[j]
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
		stage := jobStage(job{source: testJob.source, target: r.FormValue("image")})
		assert.Equal(t, stage, r.FormValue("target"))
		assert.Equal(t, "default_mode", r.FormValue("mode"))
		assert.Equal(t, "0", r.FormValue("retry"))
		assert.Equal(t, "1800", r.FormValue("timeout_seconds"))
		assert.Equal(t, "FROM "+testJob.source+" AS "+stage+"\nLABEL "+SourceLabel+"=sha256:"+strings.Repeat("a", 64)+"\n", string(data))
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"id":"task-1"}`)
	})
	for n := 1; n <= 2; n++ {
		j := job{source: testJob.source, target: fmt.Sprintf("%s:v%d", testRepo, n)}
		require.NoError(t, os.WriteFile(q.tokenFile, []byte(fmt.Sprintf("token-%d\n", n)), 0600))
		q.Enqueue(j.source, j.target, needed)
		until := waitForSubmission(t, q, j)
		require.Greater(t, time.Until(until), time.Minute)
		q.Enqueue(j.source, j.target, needed)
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
	q.Enqueue(testJob.source, testJob.target, needed)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("submission did not start")
	}
	var callers sync.WaitGroup
	for range 50 {
		callers.Go(func() { q.Enqueue(testJob.source, testJob.target, needed) })
	}
	callers.Wait()
	require.Empty(t, q.jobs)
	for i := range cap(q.jobs) + 1 {
		q.Enqueue(testJob.source, fmt.Sprintf("%s:test-%d", testRepo, i), needed)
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
	_, err := q.submit(testJob) // Missing token file.
	require.Error(t, err)
	require.Zero(t, calls.Load())
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target, needed)
	until := waitForSubmission(t, q, testJob)
	require.Positive(t, time.Until(until))
	require.Less(t, time.Until(until), time.Minute)
	q.Enqueue(testJob.source, testJob.target, needed)
	q.Close()
	require.EqualValues(t, 1, calls.Load())
}

func TestQueueSkipsUnsafeReferences(t *testing.T) {
	q := newTestQueue(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected submission") })
	q.Enqueue(testJob.target, testJob.target, needed)
	q.Enqueue(testJob.source+"\nRUN false", testJob.target, needed)
	q.Enqueue(testJob.source, "registry.example:5000/another/runtime:v1", needed)
	q.Enqueue(testJob.source, testJob.target+NydusSuffix, needed)
	q.Enqueue(testJob.source, testRepo+":"+strings.Repeat("b", 128), needed)
	q.Close()
	require.Empty(t, q.pending)
	require.Zero(t, q.recent.Len())
}

func TestQueueRechecksAcceptedBuildOnLaterMiss(t *testing.T) {
	var posts, gets atomic.Int32
	q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			id := posts.Add(1)
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"id":"task-%d","status":"queued"}`, id)
			return
		}
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, fmt.Sprintf("/api/v1/builds/task-%d", posts.Load()), r.URL.Path)
		assert.Equal(t, "Bearer new-token", r.Header.Get("Authorization"))
		switch n := gets.Add(1); n {
		case 1, 2, 5, 6:
			states := map[int32]string{1: "queued", 2: "running", 5: "failed", 6: "canceled"}
			fmt.Fprintf(w, `{"id":"task-%d","status":%q}`, posts.Load(), states[n])
		case 3:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 4:
			io.WriteString(w, `{"id":"wrong","status":"failed"}`)
		case 7:
			w.WriteHeader(http.StatusNotFound)
		case 8:
			io.WriteString(w, `{"id":"task-4","status":"succeeded"}`)
		default:
			t.Error("unexpected status request")
		}
	})
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target, needed)
	waitForSubmission(t, q, testJob)
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("new-token"), 0600))
	q.Enqueue(testJob.source, testJob.target, needed)
	require.Zero(t, gets.Load())
	for step, wantPosts := range []int32{1, 1, 1, 1, 1, 2, 2, 3, 4, 4, 5} {
		q.mu.Lock()
		old, _ := q.recent.Peek(testJob)
		old.until = time.Time{}
		old.check = nil // Exercise a later miss independently of the automatic scheduler.
		q.recent.Add(testJob, old)
		q.mu.Unlock()
		q.Enqueue(testJob.source, testJob.target, needed)
		waitForSubmission(t, q, testJob)
		require.Equal(t, wantPosts, posts.Load(), "step %d", step)
		require.EqualValues(t, []int{1, 2, 3, 4, 5, 5, 6, 6, 7, 8, 8}[step], gets.Load(), "step %d", step)
	}
}

func TestQueueRejectsInvalidTaskIDs(t *testing.T) {
	for _, payload := range []string{`{}`, `{"id":""}`, `{"id":"../bad"}`, `{"id":"a?b"}`, `{"id":"%2f"}`, `{"id":"ok"}` + strings.Repeat(" ", 64<<10)} {
		q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, payload)
		})
		require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
		_, err := q.submit(testJob)
		require.ErrorContains(t, err, "invalid BuildKit task response")
	}
}

func TestReadTokenAcceptsProjectedSecretsAndRejectsSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	projected := filepath.Join(dir, "projected")
	require.NoError(t, os.WriteFile(path, []byte("test-token\n"), 0600))
	require.NoError(t, os.Symlink(path, projected))
	token, err := readToken(projected)
	require.NoError(t, err)
	require.Equal(t, "test-token", token)
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("x", 16385)), 0600))
	_, err = readToken(projected)
	require.Error(t, err)
	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0600))
	_, err = readToken(fifo)
	require.Error(t, err)
}
