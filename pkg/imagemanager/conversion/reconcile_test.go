// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJobStageTracksContentAndDestination(t *testing.T) {
	j := job{source: "reg.example/team/python@sha256:" + strings.Repeat("a", 64), target: "reg.example/team/python:main"}
	stage := jobStage(j)
	require.Regexp(t, "^akernel-[0-9a-f]{64}$", stage)
	require.Equal(t, stage, jobStage(j))
	require.NotEqual(t, stage, jobStage(job{source: j.source, target: j.target + "-other"}))
	require.NotEqual(t, stage, jobStage(job{source: "reg.example/team/python@sha256:" + strings.Repeat("b", 64), target: j.target}))
}

func lookupQueue(t *testing.T, code int, body string) *Queue {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/builds", r.URL.Path)
		assert.Equal(t, "GET", r.Method)
		assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("test-token"), 0o600))
	return &Queue{ctx: t.Context(), client: srv.Client(), endpoint: srv.URL + "/v1/builds", tokenFile: path}
}

func TestLookupReconcilesPhysicalTag(t *testing.T) {
	j := job{source: "reg.example/team/python@sha256:" + strings.Repeat("a", 64), target: "reg.example/team/python:main"}
	stage := jobStage(j)
	now := time.Now()
	done := buildTask{ID: "finished", Target: stage, Image: j.target, ImageType: "nydus", Status: "succeeded", FinishedAt: now}
	earlier := buildTask{ID: "earlier", Target: stage, Image: j.target, ImageType: "nydus", Status: "failed", FinishedAt: now.Add(-time.Second)}
	wrong := buildTask{ID: "unrelated", Target: "different", Image: j.target, ImageType: "nydus", Status: "failed", FinishedAt: now.Add(time.Second)}
	routed := buildTask{ID: "routed", Target: stage, Image: j.target, RoutedTarget: "other.example/team/python:main", ImageType: "nydus", Status: "running"}
	oci := buildTask{ID: "oci", Image: j.target, ImageType: "oci", Status: "running"}
	active := buildTask{ID: "active", Target: stage, Image: j.target, ImageType: "nydus", Status: "running"}
	foreign := buildTask{ID: "writer", Target: "another-stage", Image: "logical.example/team/python:main", RoutedTarget: j.target + NydusSuffix, ImageType: "both", Status: "queued"}
	for _, tc := range []struct {
		name  string
		tasks []buildTask
		want  buildTask
	}{
		{"empty", []buildTask{}, buildTask{}},
		{"unrelated", []buildTask{wrong, routed, oci}, buildTask{}},
		{"terminal order", []buildTask{done, wrong, earlier}, done},
		{"lost reply", []buildTask{active, done}, active},
		{"other writer", []buildTask{done, foreign}, foreign},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.tasks)
			require.NoError(t, err)
			got, err := lookupQueue(t, http.StatusOK, string(data)).lookup(j)
			require.NoError(t, err)
			require.Equal(t, tc.want.ID, got.ID)
			require.Equal(t, tc.want.Target, got.Target)
		})
	}
}

func TestLookupDoesNotTreatAmbiguityAsAbsence(t *testing.T) {
	j := job{target: "reg.example/team/python:main"}
	for _, body := range []string{
		"", "null", "{}", "[{}]", "[] trailing", "[]" + strings.Repeat(" ", maxListBytes),
		`[{"id":"../invalid","status":"queued","image":"reg.example/team/python:main","image_type":"nydus"}]`,
		`[{"id":"good","status":"unknown","image":"reg.example/team/python:main","image_type":"nydus"}]`,
	} {
		_, err := lookupQueue(t, http.StatusOK, body).lookup(j)
		require.Error(t, err)
	}
	_, err := lookupQueue(t, http.StatusForbidden, "private-content").lookup(j)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private-content")
	require.NotContains(t, err.Error(), "test-token")
}

func TestPushDenied(t *testing.T) {
	for _, message := range []string{
		"failed to push registry/app:v1: 403 Forbidden",
		"failed to push registry.example/team/app:denied: denied: write access denied",
		"failed to push registry.example/team/forbidden:v1: authorization failed.",
		"push access denied, repository does not exist or may require authorization",
		"failed to push: insufficient_scope: authorization failed",
		"unauthorized: action: push",
		`{"action":"push","error":"insufficient_scope"}`,
		"unexpected status from PUT request to https://reg/v2/team/app/manifests/v1: 403 Forbidden",
		"POST https://reg/v2/team/app/blobs/uploads/: 401 Unauthorized",
	} {
		require.True(t, pushDenied(message), message)
	}
	for _, message := range []string{
		"", "pull access denied", "failed to push: connection reset by peer",
		"pull access denied for registry/push:v1", "failed to authorize: 401 Unauthorized",
		"failed to push: 500 Internal Server Error",
		"unexpected status from GET request to https://reg/v2/team/app/manifests/v1: 403 Forbidden",
		"failed to resolve source metadata for reg/team/base:push: unexpected status from GET request to https://reg/v2/auth: 403 Forbidden",
		"reg/team/action:push: failed to authorize: 403 Forbidden",
		"failed to resolve source metadata for action:push: unexpected status from GET request to https://reg/v2/auth: 403 Forbidden",
		"failed to push registry.example/team/app:denied: 503 Service Unavailable",
		"failed to push registry.example/team/forbidden:v1: connection reset by peer",
		"error pushing forbidden.example/team/runtime:unauthorized: connection reset by peer",
		"POST https://reg/v2/team/denied/blobs/uploads/: 503 Service Unavailable",
		"failed to push registry.example/team/image: insufficient_scope_mismatch",
	} {
		require.False(t, pushDenied(message), message)
	}
}

func TestOversizedTaskFallbackRequiresExactIdentity(t *testing.T) {
	known := buildTask{ID: "known", Image: testJob.target, Target: jobStage(testJob), ImageType: "nydus", Status: "failed"}
	other := known
	other.ID = "other"
	other.Status = "running"
	wrongStage := known
	wrongStage.Target = "different"
	routed := known
	routed.RoutedTarget = "other.example/team/runtime:v1"
	for _, list := range [][]buildTask{{other}, {known, known}, {wrongStage}, {routed}} {
		raw, err := json.Marshal(list)
		require.NoError(t, err)
		_, err = lookupQueue(t, 200, string(raw)).lookupTasks(testJob, known.ID)
		require.Error(t, err)
	}
	raw, err := json.Marshal([]buildTask{other, known})
	require.NoError(t, err)
	got, err := lookupQueue(t, 200, string(raw)).lookupTasks(testJob, known.ID)
	require.NoError(t, err)
	require.Equal(t, known, got)
	_, err = lookupQueue(t, 200, string(raw)+" trailing").lookupTasks(testJob, known.ID)
	require.Error(t, err)
}
