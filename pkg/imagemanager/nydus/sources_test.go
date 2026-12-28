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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	owner := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || r.Header.Get("Authorization") != "" || len(r.TLS.PeerCertificates) != 1 {
			t.Error("incorrect identity")
		}
		gets.Add(1)
		if code := int(status.Load()); code != 0 {
			w.WriteHeader(code)
			return
		}
		repo.ServeHTTP(w, r)
	}))
	owner.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	owner.StartTLS()
	defer owner.Close()
	pair := owner.TLS.Certificates[0]
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	crt := write("cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	key := write("key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var mirrorDown atomic.Bool
	var hits atomic.Int32
	mirror := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Host != host || r.Header.Get("Authorization") != "" || len(r.TLS.PeerCertificates) != 1 {
			t.Error("mirror identity")
		}
		if mirrorDown.Load() {
			w.WriteHeader(503)
			return
		}
		repo.ServeHTTP(w, r)
	}))
	mirror.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	mirror.StartTLS()
	defer mirror.Close()
	config, err := json.Marshal(map[string]any{
		"mirrors":      map[string]string{host: mirror.URL},
		"routes":       map[string][]string{host + "/team/app": {owner.URL}},
		"ca":           crt,
		"cert":         crt,
		"key":          key,
		"repositories": []string{host + "/team/app"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDBOXD_PULL_CONFIG", write("config", config))
	shared, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
	if err != nil {
		t.Fatal(err)
	}
	c := NewRegistryClientFromShared(shared)
	ctx := t.Context()
	pinned, ok, err := c.ResolveSource(ctx, image)
	if err != nil || !ok || !strings.Contains(pinned, "@sha256:") || gets.Load() != 0 || hits.Load() == 0 {
		t.Fatalf("pin %s %v %v", pinned, ok, err)
	}
	for _, version := range []string{"6", "", "7"} {
		tag := image + "-other" + version
		seedNydusVersion(t, origin, tag, version)
		got, matched, err := c.ResolveSource(ctx, tag)
		if err != nil || matched || got != tag {
			t.Fatalf("version %q claimed: %s %v", version, got, err)
		}
		before := hits.Load()
		if _, _, err := c.FetchAndExtractBootstrap(ctx, got, t.TempDir(), ""); err != nil || hits.Load() != before || gets.Load() != 0 {
			t.Fatalf("version %q left original bootstrap path: %v", version, err)
		}
	}
	mirrorDown.Store(true)
	if g := imageregistry.PullSources(host + "/team/app2:v1"); g != nil {
		t.Fatal("sibling admitted")
	}
	for _, code := range []int{0, 404, 429, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			status.Store(int32(code))
			client := NewRegistryClientFromShared(shared)
			got, nydus, err := client.ResolveSource(ctx, image)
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
	if _, _, err := c.ResolveSource(canceled, image); err != context.Canceled {
		t.Errorf("cancel: %v", err)
	}
}
