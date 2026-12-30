package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

func TestCheckpointExtraImages(t *testing.T) {
	module, err := imagemanager.NewModule(imagemanager.Config{
		Root: t.TempDir(), DisableCgroup: true,
		OSSTemplate: "../../configs/oss.json", NydusTemplate: "../../configs/registry.json",
		OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json",
	})
	require.NoError(t, err)
	defer module.Stop()
	t.Run("retry_unmounted_prefix", func(t *testing.T) {
		h := dindTestService(t)
		h.imageMod = module
		id := strings.Repeat("b", 32)
		chain := digest.FromString("base").String()
		source := api.DinDMount{Source: "registry.test/team/app@" + digest.FromString("manifest").String(), Tag: "registry.test/team/app:v1"}
		require.NoError(t, module.RestoreDinD(id, chain, source))
		failed := errors.New("bind failed")
		require.ErrorIs(t, module.PrepareDinD(t.Context(), id, chain, false, func(string) error { return failed }), failed)
		mounts, err := h.collectionImages(id, false)
		require.NoError(t, err)
		require.Empty(t, mounts)
		saved, err := h.collectionImages(id, true)
		require.NoError(t, err)
		require.Equal(t, source, saved[chain])
	})
	t.Run("retry_unmounted_referrers_and_restore_policy", func(t *testing.T) {
		sourceDigest := digest.FromString("source-manifest")
		const artifactType = "application/vnd.akernel.nydus.v1"
		cfg := fmt.Sprintf(`{"architecture":%q,"os":%q,"config":{"Labels":{"io.akernel.nydus.source-digest":%q}}}`, goruntime.GOARCH, goruntime.GOOS, sourceDigest)
		nydusManifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"artifactType":%q,"subject":{"digest":%q,"size":8,"mediaType":%q},"config":{"digest":%q,"size":%d,"mediaType":%q},"layers":[{"annotations":{"containerd.io/snapshot/nydus-bootstrap":"true","containerd.io/snapshot/nydus-fs-version":"5"}}]}`,
			v1.MediaTypeImageManifest, artifactType, sourceDigest, v1.MediaTypeImageManifest, digest.FromString(cfg), len(cfg), v1.MediaTypeImageConfig)
		nydusDigest := digest.FromString(nydusManifest)
		var referrerHits atomic.Int32
		reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/team/app/referrers/" + sourceDigest.String():
				referrerHits.Add(1)
				w.Header().Set("Content-Type", v1.MediaTypeImageIndex)
				idx := v1.Index{
					MediaType: v1.MediaTypeImageIndex,
					Manifests: []v1.Descriptor{{
						MediaType:    v1.MediaTypeImageManifest,
						ArtifactType: artifactType,
						Size:         int64(len(nydusManifest)),
						Digest:       nydusDigest,
					}},
				}
				idx.SchemaVersion = 2
				_ = json.NewEncoder(w).Encode(idx)
			case "/v2/team/app/manifests/" + nydusDigest.String():
				w.Header().Set("Content-Type", v1.MediaTypeImageManifest)
				_, _ = io.WriteString(w, nydusManifest)
			case "/v2/team/app/blobs/" + digest.FromString(cfg).String():
				_, _ = io.WriteString(w, cfg)
			default:
				http.NotFound(w, r)
			}
		}))
		defer reg.Close()

		host := strings.TrimPrefix(reg.URL, "http://")
		repo := host + "/team/app"
		newMod := func(trusted []string) *imagemanager.Module {
			m, err := imagemanager.NewModule(imagemanager.Config{
				Root: t.TempDir(), DisableCgroup: true, ManagedPulls: true,
				RegistrySchemes: map[string]string{host: "http"},
				Conversion:      conversion.Config{DigestReferrerRepositories: trusted},
				OSSTemplate:     "../../configs/oss.json", NydusTemplate: "../../configs/registry.json",
				OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json",
			})
			require.NoError(t, err)
			t.Cleanup(m.Stop)
			return m
		}

		// Source node preserves Referrers on an interrupted unmounted bind and writes v2 metadata.
		srcMod := newMod([]string{repo})
		h := dindTestService(t)
		h.imageMod = srcMod
		id := strings.Repeat("e", 32)
		chain := digest.FromString("referrers-chain").String()
		source := api.DinDMount{Source: repo + "@" + sourceDigest.String(), Referrers: true}
		require.NoError(t, srcMod.RestoreDinD(id, chain, source))
		failed := errors.New("bind failed")
		require.ErrorIs(t, srcMod.PrepareDinD(t.Context(), id, chain, false, func(string) error { return failed }), failed)
		recovered, err := h.collectionImages(id, false)
		require.NoError(t, err)
		require.Empty(t, recovered)
		saved, err := h.collectionImages(id, true)
		require.NoError(t, err)
		require.Equal(t, source, saved[chain])

		require.NoError(t, os.MkdirAll(filepath.Join(h.config.DinDStateRoot(), "records"), 0700))
		require.NoError(t, h.dindLeases().Create(id))
		require.NoError(t, writePrivateJSON(filepath.Join(h.config.DinDStateRoot(), "records", id+".json"), testDinDRecord(id, "sbox-ref"), 0600))
		cpDir := t.TempDir()
		unlock, err := h.checkpointExtraImages(t.Context(), id, cpDir)
		require.NoError(t, err)
		unlock()
		raw, err := os.ReadFile(filepath.Join(cpDir, extraImagesFile))
		require.NoError(t, err)
		var meta extraImages
		require.NoError(t, json.Unmarshal(raw, &meta))
		require.Equal(t, extraImagesVersion, meta.Version)
		require.Equal(t, source, meta.Images[chain])

		// Target node with trusted repository discovers the Nydus referrer on restore.
		trustedMod := newMod([]string{repo})
		before := referrerHits.Load()
		require.NoError(t, trustedMod.RestoreDinD("trusted", chain, meta.Images[chain]))
		var bound string
		require.NoError(t, trustedMod.PrepareDinD(t.Context(), "trusted", chain, false, func(ref string) error { bound = ref; return nil }))
		require.Equal(t, repo+"@"+nydusDigest.String(), bound)
		require.Greater(t, referrerHits.Load(), before)

		// Target node without the repository in DigestReferrerRepositories falls back to OCI without referrer lookup.
		untrustedMod := newMod(nil)
		before = referrerHits.Load()
		require.NoError(t, untrustedMod.RestoreDinD("untrusted", chain, meta.Images[chain]))
		bound = ""
		require.NoError(t, untrustedMod.PrepareDinD(t.Context(), "untrusted", chain, false, func(ref string) error { bound = ref; return nil }))
		require.Equal(t, source.Source, bound)
		require.Equal(t, before, referrerHits.Load())

		// Already-mounted pinned backend restores by fixed digest without re-probing referrers.
		pinned := api.DinDMount{Source: source.Source, Backend: repo + "@" + nydusDigest.String(), Referrers: true}
		require.NoError(t, untrustedMod.RestoreDinD("pinned", chain, pinned))
		bound = ""
		require.NoError(t, untrustedMod.PrepareDinD(t.Context(), "pinned", chain, false, func(ref string) error { bound = ref; return nil }))
		require.Equal(t, pinned.Backend, bound)
		require.Equal(t, before, referrerHits.Load())
	})
	for _, test := range []struct {
		name          string
		managed       bool
		foreign       bool
		existing      bool
		failCapture   bool
		cancelCapture bool
		leaveRunning  bool
	}{
		{name: "ordinary_foreign_filesystem", foreign: true},
		{name: "managed_same_filesystem", managed: true},
		{name: "managed_live_capture", managed: true, leaveRunning: true},
		{name: "managed_foreign_filesystem", managed: true, foreign: true},
		{name: "managed_foreign_existing_directory", managed: true, foreign: true, existing: true},
		{name: "managed_capture_failure", managed: true, failCapture: true},
		{name: "managed_capture_failure_existing_directory", managed: true, failCapture: true, existing: true},
		{name: "managed_capture_cancellation", managed: true, cancelCapture: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := newCheckpointTestHandler()
			h := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunsc: handler})
			h.imageMod = module
			h.config.RootDir = t.TempDir()
			root := h.config.DinDStateRoot()
			require.NoError(t, os.MkdirAll(root, 0700))
			id := strings.Repeat("a", 32)
			storeRunningSandbox(t, h, "sbox-source", config.RuntimeNameRunsc)
			if test.managed {
				require.NoError(t, os.Mkdir(filepath.Join(root, "records"), 0700))
				require.NoError(t, h.dindLeases().Create(id))
				require.NoError(t, writePrivateJSON(filepath.Join(root, "records", id+".json"), testDinDRecord(id, "sbox-source"), 0600))
				state, err := h.sandboxManager.Get("sbox-source")
				require.NoError(t, err)
				record, err := h.dindRecordForCollection(id)
				require.NoError(t, err)
				state.Metadata.DindCollectionID = record.CollectionID
				state.Metadata.Labels = map[string]string{"akernel.dind.collection": "another", "akernel.dind.owner": "another"}
				release, err := h.claimDinDSandbox(context.Background(), &record)
				require.NoError(t, err)
				defer release()
			}
			if !test.managed {
				state, err := h.sandboxManager.Get("sbox-source")
				require.NoError(t, err)
				state.Metadata.Labels = map[string]string{"akernel.dind.owner": "team-blue", "akernel.dind.collection": id}
			}
			output := filepath.Join(t.TempDir(), "checkpoint")
			if test.foreign {
				directory, err := os.MkdirTemp("/dev/shm", "sandboxd-pr101-checkpoint-")
				require.NoError(t, err)
				t.Cleanup(func() { _ = os.RemoveAll(directory) })
				output = filepath.Join(directory, "checkpoint")
				probe := filepath.Join(root, "link-probe")
				require.NoError(t, os.WriteFile(probe, nil, 0600))
				err = os.Link(probe, filepath.Join(directory, "cross-device-probe"))
				require.True(t, errors.Is(err, syscall.EXDEV), "fixture needs different filesystems: %v", err)
			}
			if test.existing {
				require.NoError(t, os.Mkdir(output, 0700))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			called := false
			handler.checkpointFn = func(_ context.Context, cfg svc.CheckpointConfig) error {
				called = true
				require.Equal(t, test.leaveRunning, cfg.LeaveRunning)
				if test.managed {
					require.NoFileExists(t, filepath.Join(cfg.Directory, ".managed-runtime.lease"))
					require.FileExists(t, filepath.Join(cfg.Directory, extraImagesFile))
				}
				require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, "checkpoint.img"), []byte("completed capture"), 0600))
				if test.failCapture {
					return errors.New("injected capture failure")
				}
				if test.cancelCapture {
					cancel()
					return ctx.Err()
				}
				return nil
			}
			_, err := h.Checkpoint(ctx, &runtime.CheckpointRequest{
				ID: "sbox-source", CheckpointDir: output, TimeoutSeconds: 5, LeaveRunning: test.leaveRunning,
			})
			failed := test.failCapture || test.cancelCapture
			if test.managed {
				pending, readErr := os.ReadDir(filepath.Join(root, "pending"))
				require.NoError(t, readErr)
				require.Empty(t, pending, "operation lease survived RPC completion")
				anchor, statErr := os.Stat(filepath.Join(root, "leases", id))
				require.NoError(t, statErr)
				links := uint64(2) // anchor and live sandbox only
				require.Equal(t, links, uint64(anchor.Sys().(*syscall.Stat_t).Nlink))
			}
			if failed {
				require.Error(t, err)
				require.True(t, called)
				if test.existing {
					entries, readErr := os.ReadDir(output)
					require.NoError(t, readErr)
					require.Empty(t, entries, "caller-owned output directory must be retained but emptied")
				} else {
					require.NoDirExists(t, output, "new output directory must be removed on failure")
				}
				return
			}
			require.NoError(t, err)
			require.True(t, called)
			_, err = os.Stat(filepath.Join(output, "checkpoint.img"))
			require.NoError(t, err)
		})
	}
}
