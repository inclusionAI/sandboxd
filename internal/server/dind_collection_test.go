package server

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/stretchr/testify/require"
)

func dindTestService(t *testing.T) *sandboxService {
	t.Helper()
	h := &sandboxService{}
	h.config.DinD = &config.DinDConfig{Root: t.TempDir(), AllowedTenants: []string{"allowed"}}
	return h
}

func TestGuestPullLocalEndpoint(t *testing.T) {
	h := dindTestService(t)
	h.interfaceMgr = &networkmanager.InterfaceManager{BridgeIp: net.IPv4(10, 88, 0, 1)}
	h.config.SelectiveEgressPort = 19004
	h.config.TrustedLocalEndpoints = []string{"10.88.0.1:19003"}
	if got := h.trustedLocalEndpoints(); !slices.Equal(got, []string{"10.88.0.1:19003", h.dindAddress()}) {
		t.Fatalf("missing GuestPull endpoint: %v", got)
	}
	h.config.DinD = nil
	if got := h.trustedLocalEndpoints(); !slices.Equal(got, []string{"10.88.0.1:19003"}) {
		t.Fatalf("unexpected GuestPull endpoint: %v", got)
	}
}

func TestPlainSandboxDoesNotAcquireDinDConfiguration(t *testing.T) {
	h := dindTestService(t)
	req := &runtime.StartRequest{Runtime: "runsc"}
	record, err := h.configureDinDRequest(req, "")
	if err != nil || record != nil || len(req.Mounts) != 0 {
		t.Fatalf("plain sandbox changed: %v", err)
	}
}

func TestRejectLegacyCheckpoint(t *testing.T) {
	h := dindTestService(t)
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "managed-runtime.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.configureDinDRequest(&runtime.StartRequest{}, directory); err == nil {
		t.Fatal("legacy checkpoint accepted without its images")
	}
}

func TestRemovedProfileFailsClosed(t *testing.T) {
	h := dindTestService(t)
	for _, extra := range []string{`{"managedRuntimeProfile":null}`, `{"dind":true,"managedRuntimeProfile":"old","dockerStorageMB":1}`, `{"managedRuntimeProfile":"old"}`} {
		_, err := h.configureDinDRequest(&runtime.StartRequest{ExtraConfig: extra}, "")
		require.ErrorContains(t, err, "was removed")
	}
	for _, data := range []string{"[plugin.managed_runtime]", "[plugin.managed_runtime.profiles.old]", "[plugin.image]\nmanagement_socket = '/tmp/old'"} {
		var cfg config.Config
		require.ErrorContains(t, decodeNodeConfig([]byte(data), &cfg), "removed")
	}
}

func TestUnsupportedDinDCheckpointVersions(t *testing.T) {
	h := dindTestService(t)
	for _, fields := range []string{"", `"version":0,`, `"version":1,`, `"version":3,`} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, extraImagesFile), []byte("{"+fields+`"tenant_id":"tenant","layout_digest":"layout","images":{}}`), 0600))
		_, err := h.prepareDinDCollection(t.Context(), &dindRecord{TenantID: "tenant", LayoutDigest: "layout"}, dir)
		require.ErrorContains(t, err, "unsupported extra image metadata version")
		require.NoDirExists(t, filepath.Join(h.config.DinDStateRoot(), "records"))
	}
	dir := t.TempDir()
	require.NoError(t, writePrivateJSON(filepath.Join(dir, extraImagesFile), extraImages{Version: 2, TenantID: "another", LayoutDigest: "layout", Images: map[string]api.DinDMount{}}, 0600))
	_, err := h.prepareDinDCollection(t.Context(), &dindRecord{TenantID: "tenant", LayoutDigest: "layout"}, dir)
	require.ErrorContains(t, err, "invalid extra image metadata")
}

func TestRefuseOldCollectionAtCustomRootBeforeReset(t *testing.T) {
	h := dindTestService(t)
	root := h.config.DinD.Root
	h.config.RootDir = t.TempDir()
	require.Equal(t, root, h.config.DinDStateRoot())
	id := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	require.NoError(t, os.Mkdir(filepath.Join(root, "records"), 0700))
	path := filepath.Join(root, "records", id+".json")
	require.NoError(t, writePrivateJSON(path, map[string]any{"collection_id": id, "lifecycle_version": 1, "profile": "@dind"}, 0600))
	require.ErrorContains(t, validateDinDRecords(root), "drain")
	require.FileExists(t, path)
}

func TestEmptyDinDAllowlistNeedsNoBridgeOrPort(t *testing.T) {
	h := dindTestService(t)
	h.config.SelectiveEgressPort = 19004
	root := h.config.DinDStateRoot()
	h.config.DinD.AllowedTenants = nil
	require.NoError(t, h.startGuestPull())
	require.Nil(t, h.stopGuestPull)
	require.Empty(t, h.trustedLocalEndpoints())
	require.Equal(t, root, h.config.DinDStateRoot())
	h.interfaceMgr = &networkmanager.InterfaceManager{BridgeIp: net.IPv4(127, 255, 25, 5)}
	occupied, err := net.Listen("tcp4", h.dindAddress())
	require.NoError(t, err)
	defer occupied.Close()
	h.config.DinD.AllowedTenants = []string{""}
	require.NoError(t, h.startGuestPull())
	_, err = h.configureDinDRequest(&runtime.StartRequest{Runtime: "runsc", ExtraConfig: `{"dind":true,"dockerStorageMB":1}`, Labels: map[string]string{"adx.tenant_id": "allowed"}}, "")
	require.ErrorContains(t, err, "not authorized")
	h.config.DinD.AllowedTenants = []string{"allowed"}
	require.Error(t, h.startGuestPull(), "configured tenant must acquire the actual listener")
	require.Contains(t, h.trustedLocalEndpoints(), h.dindAddress())
}

func TestCallerLabelsDoNotClaimDinD(t *testing.T) {
	h := newTestService(t, nil)
	h.config.RootDir = t.TempDir()
	storeRunningSandbox(t, h, "ordinary", config.RuntimeNameRunsc)
	sb, err := h.sandboxManager.Get("ordinary")
	require.NoError(t, err)
	for _, labels := range []map[string]string{
		{"akernel.dind.collection": "team-blue"},
		{"akernel.dind.owner": "team-blue"},
		{"akernel.dind.collection": "foreign", "akernel.dind.owner": "foreign", "akernel.managed_runtime.collection": "old"},
	} {
		req := &runtime.StartRequest{Labels: labels}
		record, err := h.configureDinDRequest(req, "")
		require.NoError(t, err)
		require.Nil(t, record)
		sb.Metadata.Labels = labels
		require.NoError(t, h.recoverDinDCollections(t.Context()))
		path, err := h.dindOwnerPin(t.Context(), sb.Metadata.ID, sb.Metadata)
		require.NoError(t, err)
		require.Empty(t, path)
	}
}
