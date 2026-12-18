// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/config"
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
