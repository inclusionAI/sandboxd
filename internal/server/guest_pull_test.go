// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

func TestDinDToken(t *testing.T) {
	h := dindTestService(t)
	p := h.config.DinD
	id := strings.Repeat("a", 32)
	token := id + ".secret"
	record := dindRecord{LayoutDigest: fmt.Sprintf("%064x", 1), SandboxID: "sbox-sandbox", CollectionID: id, LifecycleVersion: dindLifecycleVersion, TenantID: "allowed", TokenSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(token)))}
	root := h.config.DinDStateRoot()
	require.NoError(t, os.Mkdir(filepath.Join(root, "records"), 0700))
	require.NoError(t, writePrivateJSON(filepath.Join(root, "records", id+".json"), record, 0600))
	_, _, ok := h.pullPolicy(token)
	require.True(t, ok)
	for _, bad := range []string{"", token + "x"} {
		r := httptest.NewRequest("GET", "/v2/", nil)
		r.Header.Set("X-Akernel-Token", bad)
		w := httptest.NewRecorder()
		h.guestPull(w, r)
		require.Equal(t, http.StatusForbidden, w.Code)
	}
	p.AllowedTenants = nil
	_, _, ok = h.pullPolicy(token)
	require.False(t, ok)
}

func TestDinDPullTimeout(t *testing.T) {
	var standard, custom config.Config
	require.NoError(t, decodeNodeConfig([]byte("[plugin.dind]"), &standard))
	require.NoError(t, decodeNodeConfig([]byte("[plugin.dind]\npull_timeout = '30m'\noci_fallback_on_nydus_error = true\nregistry='registry.test'\nregistry_insecure=true"), &custom))
	require.Equal(t, 10*time.Minute, standard.DinD.PullTimeout)
	require.Equal(t, 30*time.Minute, custom.DinD.PullTimeout)
	require.True(t, custom.DinD.OCIFallbackOnNydusError)
	require.Equal(t, "http", custom.DinD.RegistrySchemes()["registry.test"])
}

func TestDinDImageAccess(t *testing.T) {
	h := &sandboxService{}
	require.NoError(t, toml.Unmarshal([]byte("[plugin.runtime]"), &h.config))

	require.Nil(t, h.config.DinD)
	require.NoError(t, toml.Unmarshal([]byte(`
[plugin.dind]
allowed_tenants = ["trusted"]
`), &h.config))
	h.config.RootDir = t.TempDir()

	require.NotNil(t, h.config.DinD)
	require.Equal(t, 10*time.Minute, h.config.DinD.PullTimeout)
	schemes := h.config.DinD.RegistrySchemes()
	require.Empty(t, schemes)
	req := &runtime.StartRequest{Runtime: "runsc", ExtraConfig: `{"dind":true}`}
	_, err := h.configureDinDRequest(req, "")
	require.ErrorContains(t, err, "not authorized")
	req.ExtraConfig = `{"dind":"false"}`
	_, err = h.configureDinDRequest(req, "")
	require.ErrorContains(t, err, "boolean")

	h.interfaceMgr = &networkmanager.InterfaceManager{BridgeIp: net.ParseIP("10.88.0.1")}
	files, err := h.prepareSandboxFiles("test", svc.SandboxDefaults{}, net.ParseIP("10.88.0.2"), false, nil, nil, "", sandboxHostsPolicy{runtime: "runsc", dind: true})
	require.NoError(t, err)
	require.Contains(t, string(files.InitialFiles()[0].Content), "10.88.0.1 sandboxd.akernel.internal\n")
}

func TestDinDToolsMount(t *testing.T) {
	h := &sandboxService{}
	dir := t.TempDir()
	writeDinDTestTools(t, dir, "bridge")
	require.NoError(t, toml.Unmarshal([]byte(fmt.Sprintf(`
[plugin.dind]
allowed_tenants = ["trusted"]
tools_dir = %q
`, dir)), &h.config))
	h.config.RootDir = t.TempDir()

	request := func() *runtime.StartRequest {
		return &runtime.StartRequest{Runtime: "runsc", WritableLayerLimitBytes: 8 << 30, ExtraConfig: `{"dind":true,"dockerStorageMB":4096}`, Labels: map[string]string{"adx.tenant_id": "trusted"}}
	}
	var previous *dindRecord
	for _, checkpoint := range []string{"", t.TempDir()} {
		req := request()
		record, err := h.configureDinDRequest(req, checkpoint)
		require.NoError(t, err)
		require.Len(t, req.Mounts, 2)
		require.Equal(t, "/opt/akernel-images", req.Mounts[0].Target)
		require.Equal(t, filepath.Join(h.config.DinDStateRoot(), "collections", record.CollectionID), req.Mounts[0].GetHostPath())
		tools := req.Mounts[1]
		require.Equal(t, dir, tools.GetHostPath())
		require.Equal(t, "/__dind", tools.Target)
		require.Equal(t, "bind", tools.Type)
		require.Equal(t, []string{"ro", "rbind"}, tools.Options)
		if previous != nil {
			require.NotEqual(t, previous.CollectionID, record.CollectionID)
			require.Equal(t, previous.LayoutDigest, record.LayoutDigest)
		}
		previous = record
	}
	for _, target := range []string{"/", "/__dind", "/__dind/child", "/other/../__dind/bridge", "/opt/akernel-images"} {
		req := request()
		req.Mounts = []*runtime.Mount{{Target: target}}
		_, err := h.configureDinDRequest(req, "")
		require.ErrorContains(t, err, "mount conflicts")
		require.Len(t, req.Mounts, 1)
	}
	req := request()
	req.ExtraConfig = `{"dind":false}`
	_, err := h.configureDinDRequest(req, "")
	require.NoError(t, err)
	require.Empty(t, req.Mounts)

	h.config.DinD.ToolsDir = ""

	req = request()
	record, err := h.configureDinDRequest(req, "")
	require.NoError(t, err)
	require.Len(t, req.Mounts, 1)
	require.NotEqual(t, previous.LayoutDigest, record.LayoutDigest)

	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))
	for _, invalid := range []string{"/", "relative", dir + "/..", dir + "/missing", file} {
		h.config.DinD.ToolsDir = invalid

		req = request()
		_, err := h.configureDinDRequest(req, "")
		require.ErrorContains(t, err, "DinD tools directory")
		require.Empty(t, req.Mounts)
		req.Labels["adx.tenant_id"] = "foreign"
		_, err = h.configureDinDRequest(req, "")
		require.ErrorContains(t, err, "not authorized")
	}
}

func TestGuestPullDigestConversionEligibility(t *testing.T) {
	diffID := digest.FromString("layer-tar")
	cfgBytes, err := json.Marshal(v1.Image{
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []digest.Digest{diffID}},
	})
	require.NoError(t, err)
	cfgDigest := digest.FromBytes(cfgBytes)
	layerDigest := digest.FromString("layer-blob")
	manifest := v1.Manifest{
		MediaType: v1.MediaTypeImageManifest,
		Config:    v1.Descriptor{MediaType: v1.MediaTypeImageConfig, Digest: cfgDigest, Size: int64(len(cfgBytes))},
		Layers:    []v1.Descriptor{{MediaType: v1.MediaTypeImageLayerGzip, Digest: layerDigest, Size: 16}},
	}
	manifest.SchemaVersion = 2
	manifestBytes, err := json.Marshal(manifest)
	require.NoError(t, err)
	manifestDigest := digest.FromBytes(manifestBytes)

	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/team/app/manifests/" + manifestDigest.String():
			w.Header().Set("Content-Type", v1.MediaTypeImageManifest)
			w.Header().Set("Docker-Content-Digest", manifestDigest.String())
			_, _ = w.Write(manifestBytes)
		case "/v2/team/app/blobs/" + cfgDigest.String():
			w.Header().Set("Content-Type", v1.MediaTypeImageConfig)
			_, _ = w.Write(cfgBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer reg.Close()

	host := strings.TrimPrefix(reg.URL, "http://")
	repo := host + "/team/app"
	for _, tc := range []struct {
		name     string
		registry string
		wantRef  bool
	}{
		{name: "configured_private_registry", registry: host, wantRef: true},
		{name: "unconfigured_registry", registry: "other.registry.test", wantRef: false},
		{name: "empty_registry", registry: "", wantRef: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mod, err := imagemanager.NewModule(imagemanager.Config{
				Root: t.TempDir(), DisableCgroup: true, ManagedPulls: true,
				RegistrySchemes: map[string]string{host: "http"},
				Conversion:      conversion.Config{DigestReferrerRepositories: []string{repo}},
				OSSTemplate:     "../../configs/oss.json", NydusTemplate: "../../configs/registry.json",
				OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json",
			})
			require.NoError(t, err)
			defer mod.Stop()

			h := dindTestService(t)
			h.config.DinD.Registry = tc.registry
			h.imageMod = mod
			id := strings.Repeat("f", 32)
			require.NoError(t, h.dindLeases().Create(id))
			unpin, err := h.pinDinDOperation(t.Context(), id, nil)
			require.NoError(t, err)
			defer unpin()

			req := httptest.NewRequest(http.MethodGet, "/v2/team/app/manifests/"+manifestDigest.String()+"?ns="+host, nil)
			body, media, err := h.resolveGuestPull(t.Context(), req, id, h.config.DinD)
			require.NoError(t, err)
			require.Equal(t, v1.MediaTypeImageManifest, media)
			require.Equal(t, manifestBytes, body)

			images, err := mod.DinDImages(id, true)
			require.NoError(t, err)
			require.Len(t, images, 1)
			for _, img := range images {
				require.Equal(t, tc.wantRef, img.Referrers)
			}
		})
	}

	// Docker Hub authorities and nil policies are never eligible for private conversion.
	for _, authority := range dockerHubAuthorities {
		require.False(t, allowGuestConversion(&config.DinDConfig{Registry: authority}, authority, authority))
	}
	require.False(t, allowGuestConversion(nil, host, host))
}
