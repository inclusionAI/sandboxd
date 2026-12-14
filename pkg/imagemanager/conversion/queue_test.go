// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/kubernetes/fake"
)

const testRepo = "registry.example/team/runtime"

var testJob = job{source: testRepo + "@sha256:" + strings.Repeat("a", 64), target: testRepo + ":v1"}

func newTestQueue(t *testing.T, handler http.HandlerFunc) *Queue {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	token := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(token, []byte("test"), 0600))
	q, err := New(Config{Enabled: true, BuildkitEndpoint: server.URL, BuildkitTokenFile: token})
	require.NoError(t, err)
	t.Cleanup(q.Close)
	return q
}

func waitForJob(t *testing.T, q *Queue) recentTask {
	t.Helper()
	var result recentTask
	require.Eventually(t, func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		result, _ = q.recent.Peek(testJob)
		return !result.until.IsZero() && !q.pending[testJob]
	}, 3*time.Second, time.Millisecond)
	return result
}

func TestLostSubmissionReconcilesWithoutDuplicate(t *testing.T) {
	var posts atomic.Int32
	task := buildTask{ID: "one", Status: "running", Image: testJob.target, ImageType: "nydus", Target: jobStage(testJob)}
	q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			assert.Equal(t, "Bearer test", r.Header.Get("Authorization"))
			assert.Equal(t, task.Target, r.FormValue("target"))
			assert.Equal(t, "nydus", r.FormValue("image_type"))
			posts.Add(1)
			w.WriteHeader(http.StatusAccepted) // Accepted, but reply body lost.
			return
		}
		if posts.Load() == 0 {
			io.WriteString(w, "[]")
			return
		}
		assert.Equal(t, "Bearer rotated", r.Header.Get("Authorization"))
		if r.URL.Path == "/v1/builds/one" {
			io.WriteString(w, `{"id":"one","status":"succeeded"}`)
			return
		}
		json.NewEncoder(w).Encode([]buildTask{task})
	})
	for range 100 {
		q.Enqueue(testJob.source, testJob.target, func(context.Context) (bool, error) { return true, nil })
	}
	missed := waitForJob(t, q)
	require.Equal(t, 1, missed.failures)
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("rotated"), 0600))
	q.retryDue(missed.until)
	active := waitForJob(t, q)
	require.Equal(t, task.ID, active.id)
	q.retryDue(active.until)
	require.Nil(t, waitForJob(t, q).check)
	require.EqualValues(t, 1, posts.Load())
}

func TestMissingAndMalformedListsBlockWrites(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusOK} {
		q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			w.WriteHeader(code)
			io.WriteString(w, "[] trailing")
		})
		_, err := q.lookup(testJob)
		require.Error(t, err)
	}
	require.True(t, pushDenied("failed to push: 403 Forbidden"))
	require.False(t, pushDenied("resolving image:push: 403 Forbidden"))
}

func TestDelayedWorkerChecksBeforeAndAfterLease(t *testing.T) {
	for _, obsoleteBeforeClaim := range []bool{true, false} {
		client := fake.NewClientset()
		q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			io.WriteString(w, "[]")
		})
		q.gate = &leaseGate{leases: client.CoordinationV1().Leases("test"), now: time.Now}
		checks := 0
		retry := recentTask{job: testJob, until: time.Now(), check: func(context.Context) (bool, error) {
			checks++
			return !obsoleteBeforeClaim && checks == 1, nil
		}}
		require.NoError(t, q.process(&retry))
		require.Nil(t, retry.check)
		if obsoleteBeforeClaim {
			require.Empty(t, client.Actions())
		} else {
			require.Equal(t, 2, checks)
			require.NotEmpty(t, client.Actions())
		}
	}
}
