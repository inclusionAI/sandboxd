// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package nydus

import (
	"context"

	"encoding/base64"
	"encoding/json"

	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

// Old images must remain accessible through the configured proxy or directly
// from the origin when optional sources are absent or unreachable.
func TestPullWithoutInternalRegistry(t *testing.T) {
	repo := registry.New()
	var proxyHits, directHits atomic.Int32
	var active, allowDirect atomic.Bool
	const fixture = "legacy:local-fixture"
	auth := base64.StdEncoding.EncodeToString([]byte(fixture))
	check := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Basic "+auth {
			w.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if active.Load() {
			directHits.Add(1)
			if !allowDirect.Load() {
				http.Error(w, "proxy required", http.StatusForbidden)
				return
			}
			if !check(w, r) {
				return
			}
		}
		repo.ServeHTTP(w, r)
	}))
	defer origin.Close()
	host := strings.TrimPrefix(origin.URL, "http://")
	repoName := host + "/team/app"
	image := repoName + ":v1"
	seedNydusRegistry(t, origin, image)
	active.Store(true)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !check(w, r) {
			return
		}
		proxyHits.Add(1)
		repo.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	missing := httptest.NewTLSServer(http.NotFoundHandler())
	dead := missing.URL
	missing.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	originAuth, err := json.Marshal(imageregistry.RegistryAuthsConfig{host: {Auth: auth}})
	if err != nil {
		t.Fatal(err)
	}
	authPath := write("origin.json", originAuth)
	cfg := func(repo, local string) string {
		data, _ := json.Marshal(map[string]string{repo: local})
		return write(filepath.Base(t.TempDir())+".json", data)
	}
	unavailable := cfg(repoName, strings.TrimPrefix(dead, "https://"))
	for _, tc := range []struct {
		name, config, proxy string
		direct              bool
	}{
		{"disabled", "", proxy.URL, false},
		{"secret absent", filepath.Join(dir, "absent"), proxy.URL, false},
		{"invalid JSON", write("invalid", []byte("{")), proxy.URL, false},
		{"repository not enrolled", cfg(host+"/team/other", "cache.example"), proxy.URL, false},
		{"invalid authority", cfg(repoName, filepath.Join(dir, "not-mounted")), proxy.URL, false},
		{"new endpoints offline", unavailable, proxy.URL, false},
		{"direct origin without proxy", unavailable, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SANDBOXD_PULL_CONFIG", tc.config)
			directHits.Store(0)
			proxyHits.Store(0)
			allowDirect.Store(tc.direct)
			shared, err := imageregistry.NewClientWithRegistrySchemes(authPath, map[string]string{host: "http"})
			if err != nil {
				t.Fatal(err)
			}
			client := NewRegistryClientFromShared(shared)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			target, matched, err := client.ResolveSource(ctx, image, tc.proxy)
			if err != nil || (!matched && target != image) || (matched && (tc.config != unavailable || tc.direct)) || directHits.Load() != 0 {
				t.Fatalf("optional resolution changed original candidate: %q %v %v, direct requests=%d", target, matched, err, directHits.Load())
			}
			isNydus, err := client.ProbeImageFormat(ctx, target, tc.proxy)
			if err != nil || !isNydus {
				t.Fatalf("legacy probe failed: %v %v", isNydus, err)
			}
			path, _, err := client.FetchAndExtractBootstrap(ctx, target, t.TempDir(), tc.proxy)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "valid-bootstrap" {
				t.Fatalf("bootstrap: %v %q", err, data)
			}
			if tc.direct && directHits.Load() == 0 || !tc.direct && (directHits.Load() != 0 || proxyHits.Load() < 4) {
				t.Fatalf("wrong route proxy=%d direct=%d", proxyHits.Load(), directHits.Load())
			}
		})
	}
}
