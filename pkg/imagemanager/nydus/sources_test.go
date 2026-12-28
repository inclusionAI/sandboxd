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

	"encoding/json"

	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

func TestDualSource(t *testing.T) {
	repo := registry.New()
	origin := httptest.NewServer(repo)
	defer origin.Close()
	host := strings.TrimPrefix(origin.URL, "http://")
	image := host + "/team/app:v1"
	seedNydusVersion(t, origin, image, "5")
	var status atomic.Int32
	var gets atomic.Int32
	owner := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == host || r.Header.Get("Authorization") != "" || r.TLS == nil {
			t.Error("wrong local registry identity")
		}
		gets.Add(1)
		if code := int(status.Load()); code != 0 {
			w.WriteHeader(code)
			return
		}
		repo.ServeHTTP(w, r)
	}))
	defer owner.Close()
	local := strings.TrimPrefix(owner.URL, "https://")
	var mirrorDown atomic.Bool
	var hits atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Host != host || r.Header.Get("Authorization") != "" {
			t.Error("mirror identity")
		}
		if mirrorDown.Load() {
			w.WriteHeader(503)
			return
		}
		repo.ServeHTTP(w, r)
	}))
	defer mirror.Close()
	config, _ := json.Marshal(map[string]string{host + "/team/app": local})
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDBOXD_PULL_CONFIG", path)
	shared, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http", local: "https"})
	if err != nil {
		t.Fatal(err)
	}
	c := NewRegistryClientFromShared(shared)
	ctx := t.Context()
	pinned, ok, err := c.ResolveSource(ctx, image, mirror.URL)
	if err != nil || !ok || !strings.Contains(pinned, "@sha256:") || gets.Load() != 0 || hits.Load() == 0 {
		t.Fatalf("pin %s %v %v", pinned, ok, err)
	}
	for _, version := range []string{"6", "", "7"} {
		tag := image + "-other" + version
		seedNydusVersion(t, origin, tag, version)
		got, matched, err := c.ResolveSource(ctx, tag, mirror.URL)
		if err != nil || matched || got != tag {
			t.Fatalf("version %q claimed: %s %v", version, got, err)
		}
		before := hits.Load()
		if _, _, err := c.FetchAndExtractBootstrap(ctx, got, t.TempDir(), ""); err != nil || hits.Load() != before || gets.Load() != 0 {
			t.Fatalf("version %q left original bootstrap path: %v", version, err)
		}
	}
	mirrorDown.Store(true)
	if _, ok, _ := c.ResolveSource(ctx, host+"/team/app2:v1", mirror.URL); ok || gets.Load() != 0 {
		t.Fatal("sibling admitted")
	}
	for _, code := range []int{0, 404, 429, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			status.Store(int32(code))
			client := NewRegistryClientFromShared(shared)
			got, nydus, err := client.ResolveSource(ctx, image, mirror.URL)
			if err != nil || (code == 0 && (!nydus || got != pinned)) || (code != 0 && (nydus || got != image)) {
				t.Fatalf("unexpected resolution %v %s %v", nydus, got, err)
			}
			path, _, err := client.FetchAndExtractBootstrap(ctx, pinned, t.TempDir(), "")
			if err != nil {
				t.Fatal(err)
			}
			if code == 0 && gets.Load() == 0 {
				t.Fatal("owner not tried after mirror failure")
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "valid-bootstrap" {
				t.Fatal("wrong bootstrap")
			}
		})
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := c.ResolveSource(canceled, image, mirror.URL); err != context.Canceled {
		t.Errorf("cancel: %v", err)
	}
}
