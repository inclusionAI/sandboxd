// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
)

const artifactType = "application/vnd.akernel.nydus.v1"

func TestDinDReferrerSelection(t *testing.T) {
	for _, tc := range []string{"hit", "empty", "null", "overlaybd", "missing field", "partial", "denied", "wrong subject", "wrong label", "wrong platform", "bad digest", "v6", "multiple", "invalid first", "all invalid", "untrusted", "ineligible"} {
		t.Run(tc, func(t *testing.T) {
			source := digest.FromString("source")
			subject, label, arch, fs := source, source, runtime.GOARCH, "5"
			switch tc {
			case "wrong subject":
				subject = digest.FromString("another")
			case "wrong label":
				label = digest.FromString("another")
			case "wrong platform":
				arch = "other"
			case "v6":
				fs = "6"
			}
			cfg := fmt.Sprintf(`{"architecture":%q,"os":%q,"config":{"Labels":{"io.akernel.nydus.source-digest":%q}}}`, arch, runtime.GOOS, label)
			m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"artifactType":%q,
                "subject":{"digest":%q,"size":8,"mediaType":%q},
                "config":{"digest":%q,"size":%d,"mediaType":%q},
                "layers":[{"annotations":{"containerd.io/snapshot/nydus-bootstrap":"true","containerd.io/snapshot/nydus-fs-version":%q}}]}`,
				v1.MediaTypeImageManifest, artifactType, subject, v1.MediaTypeImageManifest, digest.FromString(cfg), len(cfg), v1.MediaTypeImageConfig, fs)
			ref := v1.Descriptor{MediaType: v1.MediaTypeImageManifest, ArtifactType: artifactType, Size: int64(len(m)), Digest: digest.FromString(m)}
			alternate := m + " "
			if tc == "invalid first" || tc == "all invalid" {
				alternate = strings.Replace(m, subject.String(), digest.FromString("other subject").String(), 1)
			}
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Path {
				case "/v2/":
					w.WriteHeader(200)
				case "/v2/team/app/referrers/" + source.String():
					w.Header().Set("Content-Type", v1.MediaTypeImageIndex)
					idx := v1.Index{MediaType: v1.MediaTypeImageIndex, Manifests: []v1.Descriptor{ref}}
					idx.SchemaVersion = 2
					switch tc {
					case "empty":
						idx.Manifests = []v1.Descriptor{}
					case "null":
						idx.Manifests = nil
					case "overlaybd":
						idx.Manifests[0].ArtifactType = "application/vnd.containerd.overlaybd.native.v1+json"
					case "missing field":
						fmt.Fprintf(w, `{"schemaVersion":2,"mediaType":%q}`, v1.MediaTypeImageIndex)
						return
					case "partial":
						w.Header().Set("Link", `</partial>; rel="next"`)
						idx.Manifests = nil
					case "denied":
						w.WriteHeader(http.StatusForbidden)
						return
					case "multiple", "invalid first", "all invalid":
						other := ref
						other.Digest, other.Size = digest.FromString(alternate), int64(len(alternate))
						idx.Manifests = []v1.Descriptor{other, ref}
						if tc == "multiple" {
							idx.Manifests = []v1.Descriptor{ref, other}
						}
					}
					json.NewEncoder(w).Encode(idx)
				case "/v2/team/app/manifests/" + digest.FromString(alternate).String():
					if tc == "multiple" {
						t.Error("unexpected lookup after a verified match")
					}
					io.WriteString(w, alternate)
				case "/v2/team/app/manifests/" + ref.Digest.String():
					if tc == "bad digest" || tc == "all invalid" {
						io.WriteString(w, "changed")
						return
					}
					io.WriteString(w, m)
				case "/v2/team/app/blobs/" + digest.FromString(cfg).String():
					io.WriteString(w, cfg)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			repo := strings.TrimPrefix(server.URL, "http://") + "/team/app"
			src, err := name.NewDigest(repo+"@"+source.String(), name.StrictValidation)
			require.NoError(t, err)
			client, err := imageregistry.NewClient("")
			require.NoError(t, err)
			worker := HttpWorker{nydusClient: nydus.NewRegistryClientFromShared(client), referrerRepositories: []string{repo}}
			if tc == "untrusted" {
				worker.referrerRepositories = []string{repo + "-other"}
			}
			record := DinDMount{Source: src.Name(), Referrers: tc != "ineligible"}
			backend, err := worker.dindBackend(t.Context(), record, src)
			switch tc {
			case "untrusted", "ineligible":
				require.Zero(t, requests.Load())
				fallthrough
			case "empty", "null", "overlaybd":
				require.NoError(t, err)
				require.Equal(t, src.Name(), backend)
			case "hit", "multiple", "invalid first":
				require.NoError(t, err)
				require.Equal(t, repo+"@"+ref.Digest.String(), backend)
			default:
				require.Error(t, err)
			}
		})
	}
}

func TestDinDReferrerMissEnqueuesOnceAndPinsOCI(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			return
		}
		if fail.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", v1.MediaTypeImageIndex)
		fmt.Fprintf(w, `{"schemaVersion":2,"mediaType":%q,"manifests":[]}`, v1.MediaTypeImageIndex)
	}))
	defer registry.Close()
	repo := strings.TrimPrefix(registry.URL, "http://") + "/team/app"
	src := repo + "@" + digest.FromString("source").String()
	chain := digest.FromString("chain").String()
	submitted := make(chan string, 2)
	build := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v2/conversions" || r.Header.Get("Authorization") != "Bearer test" {
			t.Errorf("invalid conversion request")
		}
		body, _ := io.ReadAll(r.Body)
		submitted <- string(body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer build.Close()
	token := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(token, []byte("test"), 0600))
	q, err := conversion.New(conversion.Config{Enabled: true, BuildkitEndpoint: build.URL, BuildkitAPIVersion: "v2", BuildkitTokenFile: token})
	require.NoError(t, err)
	defer q.Close()
	client, err := imageregistry.NewClient("")
	require.NoError(t, err)
	store, err := OpenMountStore(filepath.Join(t.TempDir(), "mount.db"))
	require.NoError(t, err)
	defer store.Close()
	w := HttpWorker{mountStore: store, conversion: q, nydusClient: nydus.NewRegistryClientFromShared(client), referrerRepositories: []string{repo}}
	bind := func(got string) error { require.Equal(t, src, got); return nil }
	require.NoError(t, w.RegisterDinD(t.Context(), "denied", chain, src, "", true))
	require.Error(t, w.PrepareDinD(t.Context(), "denied", chain, false, bind))
	require.NoError(t, w.PrepareDinD(t.Context(), "denied", chain, true, bind))
	require.Empty(t, submitted)
	fail.Store(false)
	for _, owner := range []string{"first", "second"} {
		require.NoError(t, w.RegisterDinD(t.Context(), owner, chain, src, "", true))
		require.NoError(t, w.PrepareDinD(t.Context(), owner, chain, false, bind))
	}
	select {
	case body := <-submitted:
		require.JSONEq(t, fmt.Sprintf(`{"image":%q,"image_type":"nydus"}`, src), body)
	case <-time.After(2 * time.Second):
		t.Fatal("missing digest conversion")
	}
	entries, err := w.DinDMounts("first")
	require.NoError(t, err)
	require.Equal(t, DinDMount{Source: src, Backend: src}, entries[chain])
	fail.Store(true)
	require.NoError(t, w.RestoreDinD("restored", chain, entries[chain]))
	require.NoError(t, w.PrepareDinD(context.Background(), "restored", chain, false, bind))
	require.Empty(t, submitted)
}
