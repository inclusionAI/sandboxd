// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const aliasHost = "registry-vpc.example:5000"
const primaryHost = "registry.example:5000"

func TestRegistryAliases(t *testing.T) {
	for _, bad := range []map[string]string{
		{"": "a.example"}, {"registry.example/owner": "b.example"}, {"a.example": "https://b.example"},
		{"a.example": "bad.example:70000"}, {"a.example": "user@b.example"},
		{"a.example": "b.example", "b.example": "c.example"}, {"a.example": "a.example"},
	} {
		_, err := New(Config{Enabled: true, BuildkitEndpoint: "https://builder.example", BuildkitTokenFile: "/token", RegistryAliases: bad})
		require.Error(t, err)
	}
	aliases := map[string]string{aliasHost: primaryHost}
	mapped, err := registryAliases(aliases)
	require.NoError(t, err)
	delete(aliases, aliasHost)
	require.Equal(t, primaryHost, mapped[aliasHost])
	alias := job{source: strings.Replace(testJob.source, primaryHost, aliasHost, 1), target: strings.Replace(testJob.target, primaryHost, aliasHost, 1)}
	taskList := fmt.Sprintf(`[{"id":"other","status":"running","image":%q,"image_type":"nydus"}]`, testJob.target)
	lookup := lookupQueue(t, http.StatusOK, taskList)
	got, err := lookup.lookup(alias)
	require.NoError(t, err)
	require.Empty(t, got.ID)
	lookup.aliases = mapped
	got, err = lookup.lookup(alias)
	require.NoError(t, err)
	require.Equal(t, "other", got.ID)

	var posts atomic.Int32
	q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		assert.Equal(t, alias.target, r.FormValue("image"))
		assert.Equal(t, jobStage(testJob), r.FormValue("target"))
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"id":"one","status":"queued"}`)
	})
	q.aliases = mapped
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(alias.source, alias.target, needed)
	waitForSubmission(t, q, testJob)
	q.Enqueue(testJob.source, testJob.target, needed)
	q.Close()
	require.Empty(t, q.pending)
	require.EqualValues(t, 1, posts.Load())
}

func TestQueueDeduplicatesRegistryCaseWithoutFoldingTags(t *testing.T) {
	q := newTestQueueWithList(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		json.NewEncoder(w).Encode([]buildTask{{ID: "active", Status: "running", Image: testJob.target, ImageType: "nydus", Target: jobStage(testJob)}})
	})
	q.aliases = map[string]string{aliasHost: primaryHost}
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	upper := job{source: strings.Replace(testJob.source, primaryHost, strings.ToUpper(aliasHost), 1), target: strings.Replace(testJob.target, primaryHost, strings.ToUpper(aliasHost), 1)}
	require.Equal(t, testJob, q.key(upper))
	require.Equal(t, testRepo+":V1", q.canonical(strings.ToUpper(primaryHost)+"/team/runtime:V1"))
	q.Enqueue(upper.source, upper.target, needed)
	waitForSubmission(t, q, testJob)
	q.Close()
	got, _ := q.recent.Peek(testJob)
	require.Equal(t, "active", got.id)
	require.Equal(t, upper, got.job)
}

func TestDelayedWorkersYieldToNewDigest(t *testing.T) {
	var clock, posts atomic.Int64
	clock.Store(time.Now().Unix())
	leases := &leaseStore{}
	worker := func() *Queue {
		q := newTestQueue(t, func(w http.ResponseWriter, r *http.Request) {
			posts.Add(1)
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"id":"submitted","status":"succeeded"}`)
		})
		q.gate = &leaseGate{leases: leases, now: func() time.Time { return time.Unix(clock.Load(), 0) }}
		require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
		return q
	}
	// All old workers wake first. Neither their expired probes nor their
	// retry timers may claim the destination once the source tag has moved.
	var moved atomic.Bool
	old := make([]*Queue, 4)
	for i := range old {
		old[i] = worker()
		old[i].Enqueue(testJob.source, testJob.target, func(context.Context) (bool, error) { return !moved.Load(), nil })
		waitForSubmission(t, old[i], testJob)
	}
	moved.Store(true)
	latest := job{source: testRepo + "@sha256:" + strings.Repeat("b", 64), target: testJob.target}
	fresh := worker()
	fresh.Enqueue(latest.source, latest.target, needed)
	due := waitForSubmission(t, fresh, latest)
	require.EqualValues(t, 1, posts.Load())
	version := leases.version
	clock.Add(110)
	for _, q := range old[1:] {
		require.Nil(t, nextAttempt(t, q).check)
	}
	require.Equal(t, version, leases.version)
	fresh.retryDue(due)
	waitForSubmission(t, fresh, latest)
	require.EqualValues(t, 2, posts.Load())
}

func TestLeaseRechecksUnderClaimAndYieldsUnusedWindow(t *testing.T) {
	q := newTestQueue(t, func(http.ResponseWriter, *http.Request) { t.Error("obsolete submission") })
	store := &leaseStore{}
	q.gate = &leaseGate{leases: store, now: time.Now}
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	// Tag moves after preflight and before submission.
	var checks int
	j := recentTask{job: testJob, until: time.Now(), check: func(context.Context) (bool, error) {
		checks++
		return checks == 1, nil
	}}
	require.NoError(t, q.process(&j))
	require.Equal(t, 2, checks)
	require.Nil(t, j.check)
	claim, err := q.gate.claim(t.Context(), testJob.target)
	require.NoError(t, err)
	require.NotNil(t, claim)
	require.Empty(t, claim.Annotations[attemptsAnnotation])
	// A delayed release after a reservation must fail its resourceVersion CAS.
	stale := claim.DeepCopy()
	_, _, err = q.gate.reserve(t.Context(), claim, jobStage(testJob), buildTask{})
	require.NoError(t, err)
	q.gate.expireUnused(t.Context(), stale)
	busy, err := q.gate.claim(t.Context(), testJob.target)
	require.NoError(t, err)
	require.Nil(t, busy)
	require.Contains(t, store.item.Annotations[attemptsAnnotation], jobStage(testJob))
}

func TestQueueImmediateDenialAndRemoteCooldown(t *testing.T) {
	var posts atomic.Int32
	deniedAt := time.Now().Add(-time.Minute)
	handle := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if posts.Load() == 0 {
				io.WriteString(w, "[]")
				return
			}
			fmt.Fprintf(w, `[{"id":"rejected","status":"failed","image":%q,"target":"other","image_type":"nydus","error":"failed to push: 403 Forbidden","finished_at":%q}]`, testJob.target, deniedAt.Format(time.RFC3339Nano))
			return
		}
		posts.Add(1)
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"id":"rejected","status":"failed","error":"failed to push: 403 Forbidden"}`)
	}
	q := newTestQueueWithList(t, handle)
	require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
	q.Enqueue(testJob.source, testJob.target, needed)
	paused := waitForSubmission(t, q, testJob)
	require.Greater(t, time.Until(paused), 29*time.Minute)
	for i := 2; i <= 20; i++ {
		j := job{source: testJob.source, target: fmt.Sprintf("%s:v%d", testRepo, i)}
		q.Enqueue(j.source, j.target, needed)
		require.Equal(t, paused, waitForSubmission(t, q, j))
	}
	// A fresh worker using another route learns the same repository's
	// cooldown from the retained task, without extending it.
	other := newTestQueueWithList(t, handle)
	other.aliases = map[string]string{aliasHost: primaryHost}
	require.NoError(t, os.WriteFile(other.tokenFile, []byte("token"), 0600))
	other.Enqueue(strings.Replace(testJob.source, primaryHost, aliasHost, 1), aliasHost+"/team/runtime:next", needed)
	until := waitForSubmission(t, other, job{source: testJob.source, target: testRepo + ":next"})
	require.True(t, until.Equal(deniedAt.Add(pushCooldown)))
	require.EqualValues(t, 1, posts.Load())
}

func TestLookupStreamsFullTaskList(t *testing.T) {
	var b strings.Builder
	b.WriteByte('[')
	for i := range 1800 {
		fmt.Fprintf(&b, `{"id":"id-%d","status":"succeeded","image":"other.example/team/app:v1","image_type":"nydus","detail":%q},`, i, strings.Repeat("x", 560))
	}
	fmt.Fprintf(&b, `{"id":"last","status":"queued","image":%q,"image_type":"nydus"}]`, testJob.target)
	require.Greater(t, b.Len(), 1<<20)
	got, err := lookupQueue(t, http.StatusOK, b.String()).lookup(testJob)
	require.NoError(t, err)
	require.Equal(t, "last", got.ID)
	_, err = lookupQueue(t, http.StatusOK, strings.TrimSuffix(b.String(), "]")).lookup(testJob)
	require.Error(t, err)
}

// Ten independent submitters share only the API server and the task list.
// Use a simulated Lease clock so a retry storm can be exercised without
// sleeps. Losing a reply and repeatedly observing one failure must leave
// the same finite budget as ordinary accepted jobs.
func TestQueueClusterRetryBudget(t *testing.T) {
	var clock atomic.Int64
	epoch := time.Now().Truncate(time.Second)
	clock.Store(epoch.Unix())
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	var posts atomic.Int32
	var latest atomic.Pointer[buildTask]
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			last := latest.Load()
			if last == nil {
				io.WriteString(w, "[]")
				return
			}
			if r.URL.Path == "/api/v1/builds" {
				json.NewEncoder(w).Encode([]*buildTask{last})
				return
			}
			json.NewEncoder(w).Encode(last)
			return
		}
		n := posts.Add(1)
		task := buildTask{ID: fmt.Sprintf("task-%d", n), Status: "failed", Image: testJob.target, ImageType: "nydus", Target: jobStage(testJob), FinishedAt: now(), Error: "temporary exporter failure"}
		latest.Store(&task)
		w.WriteHeader(http.StatusAccepted)
		if n%2 == 0 {
			return
		} // accepted but reply lost
		fmt.Fprintf(w, `{"id":%q,"status":"queued"}`, task.ID)
	}
	leases := &leaseStore{}
	queues := make([]*Queue, 10)
	for i := range queues {
		q := newTestQueueWithList(t, handler)
		q.gate = &leaseGate{leases: leases, now: now}
		require.NoError(t, os.WriteFile(q.tokenFile, []byte("token"), 0600))
		queues[i] = q
		q.Enqueue(testJob.source, testJob.target, needed)
		waitForSubmission(t, q, testJob)
	}
	require.EqualValues(t, 1, posts.Load())
	// Wake all workers every minute, even if the scheduler would wait longer.
	// The cluster budget must protect the target independently of local timers.
	for minute := 1; minute <= 21; minute++ {
		clock.Add(60)
		for _, q := range queues {
			nextAttempt(t, q)
		}
		if minute == 20 {
			require.EqualValues(t, 6, posts.Load())
		}
	}
	require.EqualValues(t, 6, posts.Load())
	// Recreating a worker without local history cannot bypass the shared cap.
	fresh := newTestQueueWithList(t, handler)
	fresh.gate = &leaseGate{leases: leases, now: now}
	require.NoError(t, os.WriteFile(fresh.tokenFile, []byte("token"), 0600))
	clock.Add(60)
	fresh.Enqueue(testJob.source, testJob.target, needed)
	require.Greater(t, time.Until(waitForSubmission(t, fresh, testJob)), 37*time.Minute)
	require.EqualValues(t, 6, posts.Load())
}
