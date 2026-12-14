// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"encoding/json"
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

// Advance the scheduler without a real sleep or a second sandbox request.
func nextAttempt(t *testing.T, q *Queue) recentTask {
	t.Helper()
	due := waitForSubmission(t, q, testJob)
	q.retryDue(due)
	waitForSubmission(t, q, testJob)
	q.mu.Lock()
	defer q.mu.Unlock()
	state, _ := q.recent.Peek(testJob)
	return state
}

func TestQueueReconcilesLostResponseAfterOutage(t *testing.T) {
	var posts, lists atomic.Int32
	q := newTestQueueWithList(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
			w.WriteHeader(http.StatusAccepted) // response body lost after acceptance
			return
		}
		if r.URL.Path == "/api/v1/builds/recovered" {
			io.WriteString(w, `{"id":"recovered","status":"succeeded"}`)
			return
		}
		switch lists.Add(1) {
		case 1, 2, 4:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			io.WriteString(w, "[]")
		default:
			fmt.Fprintf(w, `[{"id":"recovered","status":"running","image":%q,"image_type":"nydus","target":%q}]`, testJob.target, jobStage(testJob))
		}
	})
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target, needed)
	first := waitForSubmission(t, q, testJob)
	require.Less(t, time.Until(first), time.Minute)
	second := nextAttempt(t, q)
	require.Greater(t, second.until.Sub(first), 25*time.Second)
	require.Zero(t, posts.Load())
	nextAttempt(t, q)
	require.EqualValues(t, 1, posts.Load())
	nextAttempt(t, q) // status list unavailable, must not submit
	recovered := nextAttempt(t, q)
	require.Equal(t, "recovered", recovered.id)
	done := nextAttempt(t, q)
	require.Empty(t, done.id)
	require.Nil(t, done.check)
	require.EqualValues(t, 1, posts.Load())
}

func TestQueueRecoversOversizedFailureWithoutBlindRetry(t *testing.T) {
	var posts, lists atomic.Int32
	known := buildTask{ID: "known", Status: "failed", Image: testJob.target, ImageType: "nydus", Target: jobStage(testJob), Error: strings.Repeat("x", 64<<10)}
	q := newTestQueueWithList(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"id":"known","status":"queued"}`)
			return
		}
		if r.URL.Path == "/api/v1/builds" {
			if lists.Add(1) <= 2 {
				io.WriteString(w, "[]")
				return
			}
			json.NewEncoder(w).Encode([]buildTask{known})
			return
		}
		assert.Equal(t, "/api/v1/builds/known", r.URL.Path)
		json.NewEncoder(w).Encode(known)
	})
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target, needed)
	require.Equal(t, "known", nextAttempt(t, q).id) // Missing from list, retain ID.
	failed := nextAttempt(t, q)
	require.Empty(t, failed.id) // Confirmed terminal, back off before a new submission.
	require.Equal(t, 2, failed.failures)
	require.EqualValues(t, 1, posts.Load())
	require.EqualValues(t, 3, lists.Load())
	nextAttempt(t, q)
	require.EqualValues(t, 2, posts.Load())
	require.EqualValues(t, 4, lists.Load())
}

func TestQueueStaleJobAndOtherWriters(t *testing.T) {
	var lists, checks atomic.Int32
	q := newTestQueueWithList(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/api/v1/builds", r.URL.Path)
		if lists.Add(1) == 1 {
			fmt.Fprintf(w, `[{"id":"other","status":"running","image":%q,"image_type":"nydus","target":"older-digest"}]`, testJob.target)
			return
		}
		io.WriteString(w, "[]")
	})
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target, func(ctx context.Context) (bool, error) {
		checks.Add(1)
		_, ok := ctx.Deadline()
		assert.True(t, ok)
		return false, nil // registry tag moved while waiting for the previous writer
	})
	waitForSubmission(t, q, testJob)
	require.Zero(t, checks.Load())
	state := nextAttempt(t, q)
	require.Nil(t, state.check)
	require.EqualValues(t, 1, checks.Load())
}

func TestQueuePausesOnlyDeniedRepository(t *testing.T) {
	var posts atomic.Int32
	q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, `{"id":"rejected","status":"failed","error":"failed to push image: insufficient_scope: authorization failed"}`)
			return
		}
		posts.Add(1)
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"id":"rejected","status":"queued"}`)
	})
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target, needed)
	paused := nextAttempt(t, q)
	require.Nil(t, paused.check)
	require.Greater(t, time.Until(paused.until), 29*time.Minute)
	second := job{source: testJob.source, target: testRepo + ":v2"}
	q.Enqueue(second.source, second.target, needed)
	require.Equal(t, paused.until, waitForSubmission(t, q, second))
	require.EqualValues(t, 1, posts.Load())
	other := job{source: testRepo + "2" + testJob.source[len(testRepo):], target: testRepo + "2:v2"}
	q.Enqueue(other.source, other.target, needed)
	waitForSubmission(t, q, other)
	require.EqualValues(t, 2, posts.Load())
}

func TestQueueLeaseAcrossWorkers(t *testing.T) {
	var posts atomic.Int32
	builder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, "[]")
			return
		}
		posts.Add(1)
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"id":"one"}`)
	}))
	defer builder.Close()
	token := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(token, []byte("token"), 0600))
	leases := &leaseStore{}
	workers := make([]*Queue, 100)
	var group sync.WaitGroup
	start := make(chan struct{})
	for i := range workers {
		q, err := New(Config{Enabled: true, BuildkitEndpoint: builder.URL, BuildkitTokenFile: token})
		require.NoError(t, err)
		defer q.Close()
		q.gate = &leaseGate{leases: leases, now: time.Now}
		workers[i] = q
		group.Go(func() { <-start; q.Enqueue(testJob.source, testJob.target, needed) })
	}
	close(start)
	group.Wait()
	for _, q := range workers {
		waitForSubmission(t, q, testJob)
	}
	require.EqualValues(t, 1, posts.Load())
}

func TestQueueLeaseDeniedAndRetryLimit(t *testing.T) {
	q := newTestQueueWithList(t, func(w http.ResponseWriter, r *http.Request) { t.Error("BuildKit contacted without Lease") })
	q.gate = &leaseGate{leases: &leaseStore{denyWrite: true}, now: time.Now}
	q.Enqueue(testJob.source, testJob.target, needed)
	var state recentTask
	for range 5 {
		state = nextAttempt(t, q)
	}
	require.Equal(t, 6, state.failures)
	require.Nil(t, state.check)
}
