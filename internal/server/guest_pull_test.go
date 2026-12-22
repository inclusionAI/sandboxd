// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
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
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

func TestDinDToken(t *testing.T) {
	h := managedTestService(t)
	p := h.config.ManagedRuntimeProfiles["compose-v1"]
	p.DinD = true
	h.config.ManagedRuntimeProfiles["compose-v1"] = p
	id := strings.Repeat("a", 32)
	token := id + ".secret"
	record := managedRecord{CollectionID: id, LifecycleVersion: managedLifecycleVersion, Profile: "compose-v1", TenantID: "allowed", ProfileDigest: profileFingerprint(p), TokenSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(token)))}
	root := h.config.ManagedRuntimeRoot
	require.NoError(t, os.Mkdir(filepath.Join(root, "records"), 0700))
	require.NoError(t, writePrivateJSON(filepath.Join(root, "records", id+".json"), record, 0600))
	p.Image = "registry.test/tools@sha256:" + strings.Repeat("b", 64)
	h.config.ManagedRuntimeProfiles["compose-v1"] = p
	_, _, ok := h.pullProfile(token)
	require.True(t, ok)
	for _, bad := range []string{"", token + "x"} {
		r := httptest.NewRequest("GET", "/v2/", nil)
		r.Header.Set("X-Akernel-Token", bad)
		w := httptest.NewRecorder()
		h.guestPull(w, r)
		require.Equal(t, http.StatusForbidden, w.Code)
	}
	p.AllowedTenants = nil
	h.config.ManagedRuntimeProfiles["compose-v1"] = p
	_, _, ok = h.pullProfile(token)
	require.False(t, ok)
}

func TestDinDPullTimeout(t *testing.T) {
	var cfg config.Config
	require.NoError(t, toml.Unmarshal([]byte(`
[plugin.managed_runtime.profiles.standard]
dind = true
[plugin.managed_runtime.profiles.large]
dind = true
pull_timeout = "30m"
oci_fallback_on_nydus_error = true
`), &cfg))
	standard := cfg.ManagedRuntimeProfiles["standard"]
	large := cfg.ManagedRuntimeProfiles["large"]
	require.Equal(t, 10*time.Minute, standard.PullTimeout)
	require.Equal(t, 30*time.Minute, large.PullTimeout)
	require.False(t, standard.OCIFallbackOnNydusError)
	require.True(t, large.OCIFallbackOnNydusError)
	require.Equal(t, profileFingerprint(standard), profileFingerprint(large))
}

func TestDinDImageAccess(t *testing.T) {
	h := &sandboxService{}
	require.NoError(t, toml.Unmarshal([]byte("[plugin.runtime]"), &h.config))
	configureDinD(&h.config)
	require.False(t, h.config.HasGuestPulls())
	require.NoError(t, toml.Unmarshal([]byte(`
[plugin.dind]
allowed_tenants = ["trusted"]
`), &h.config))
	h.config.RootDir = t.TempDir()
	configureDinD(&h.config)
	require.True(t, h.config.HasGuestPulls())
	require.Equal(t, 10*time.Minute, h.config.ManagedRuntimeProfiles[dindCollection].PullTimeout)
	schemes, err := h.config.RegistrySchemes()
	require.NoError(t, err)
	require.Empty(t, schemes)
	req := &runtime.StartRequest{Runtime: "runsc", ExtraConfig: `{"dind":true}`}
	key, err := managedProfileSelection(req)
	require.NoError(t, err)
	require.Equal(t, dindCollection, key)
	_, err = h.configureManagedRuntime(req, "")
	require.ErrorContains(t, err, "not authorized")
	req.ExtraConfig = `{"dind":"false"}`
	_, err = managedProfileSelection(req)
	require.ErrorContains(t, err, "boolean")

	h.interfaceMgr = &networkmanager.InterfaceManager{BridgeIp: net.ParseIP("10.88.0.1")}
	files, err := h.prepareSandboxFiles("test", svc.SandboxDefaults{}, net.ParseIP("10.88.0.2"), false, nil, nil, "", sandboxHostsPolicy{runtime: "runsc", dind: true})
	require.NoError(t, err)
	require.Contains(t, string(files.InitialFiles()[0].Content), "10.88.0.1 sandboxd.akernel.internal\n")
}

func TestBuildProfileRejectsOtherRepositoriesAndTags(t *testing.T) {
	h := managedTestService(t)
	id := strings.Repeat("a", 32)
	require.NoError(t, h.managedLeases().Create(id))
	require.NoError(t, h.managedLeases().Pin(t.Context(), id, filepath.Join(h.config.ManagedRuntimeRoot, "owners", "live")))
	profile := config.ManagedRuntimeProfile{Registry: "registry.test", RepositoryPrefix: "managed/session/"}
	for _, path := range []string{"managed/other/app/manifests/sha256:" + strings.Repeat("a", 64), "managed/session/app/manifests/latest"} {
		r := httptest.NewRequest("GET", "/v2/"+path+"?ns=registry.test", nil)
		_, _, err := h.resolveGuestPull(t.Context(), r, id, profile)
		require.ErrorIs(t, err, errNoCollection)
	}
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
	configureDinD(&h.config)
	request := func() *runtime.StartRequest {
		return &runtime.StartRequest{Runtime: "runsc", ExtraConfig: `{"dind":true}`, Labels: map[string]string{"adx.tenant_id": "trusted"}}
	}
	var previous *managedRecord
	for _, checkpoint := range []string{"", t.TempDir()} {
		req := request()
		record, err := h.configureManagedRuntime(req, checkpoint)
		require.NoError(t, err)
		require.Len(t, req.Mounts, 2)
		require.Equal(t, "/opt/akernel-images", req.Mounts[0].Target)
		require.Equal(t, filepath.Join(h.config.ManagedRuntimeRoot, "collections", record.CollectionID), req.Mounts[0].GetHostPath())
		tools := req.Mounts[1]
		require.Equal(t, dir, tools.GetHostPath())
		require.Equal(t, "/__dind", tools.Target)
		require.Equal(t, "bind", tools.Type)
		require.Equal(t, []string{"ro", "rbind"}, tools.Options)
		if previous != nil {
			require.NotEqual(t, previous.CollectionID, record.CollectionID)
			require.Equal(t, previous.ProfileDigest, record.ProfileDigest)
		}
		previous = record
	}
	for _, target := range []string{"/", "/__dind", "/__dind/child", "/other/../__dind/bridge", "/opt/akernel-images"} {
		req := request()
		req.Mounts = []*runtime.Mount{{Target: target}}
		_, err := h.configureManagedRuntime(req, "")
		require.ErrorContains(t, err, "mount conflicts")
		require.Len(t, req.Mounts, 1)
	}
	req := request()
	req.ExtraConfig = `{"dind":false}`
	_, err := h.configureManagedRuntime(req, "")
	require.NoError(t, err)
	require.Empty(t, req.Mounts)

	h.config.DinD.ToolsDir = ""
	configureDinD(&h.config)
	req = request()
	record, err := h.configureManagedRuntime(req, "")
	require.NoError(t, err)
	require.Len(t, req.Mounts, 1)
	require.NotEqual(t, previous.ProfileDigest, record.ProfileDigest)

	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))
	for _, invalid := range []string{"/", "relative", dir + "/..", dir + "/missing", file} {
		h.config.DinD.ToolsDir = invalid
		configureDinD(&h.config)
		req = request()
		_, err := h.configureManagedRuntime(req, "")
		require.ErrorContains(t, err, "DinD tools directory")
		require.Empty(t, req.Mounts)
		req.Labels["adx.tenant_id"] = "foreign"
		_, err = h.configureManagedRuntime(req, "")
		require.ErrorContains(t, err, "not authorized")
	}
}
