package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	dockerconfig "github.com/docker/cli/cli/config"
	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
)

func managedTestService(t *testing.T) *sandboxService {
	t.Helper()
	return &sandboxService{config: config.Config{PluginConfig: config.PluginConfig{ManagedRuntimeConfig: config.ManagedRuntimeConfig{
		ManagedRuntimeRoot: t.TempDir(), ManagedRuntimeProfiles: map[string]config.ManagedRuntimeProfile{"compose-v1": {
			Image: "registry.test/tools@sha256:" + strings.Repeat("a", 64), Registry: "registry.test", ProviderURL: "http://node.internal:8840",
			BuildkitEndpoint: "tcp://builder.internal:9094", BootstrapRoot: "/operator/runtime.img", AllowedTenants: []string{"allowed"}, WritableMB: 4096,
		}},
	}}}}
}

func writeManagedAuthFixture(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestManagedRegistryAuthUsesSharedParser(t *testing.T) {
	auth := base64.StdEncoding.EncodeToString([]byte("reader:test-password"))
	for _, input := range []string{
		`{"registry.test":{"Auth":%q}}`,
		`{"auths":{"registry.test":{"auth":%q}}}`,
		`{"auths":{"https://registry.test/v1/":{"auth":%q}}}`,
	} {
		path := writeManagedAuthFixture(t, fmt.Sprintf(input, auth))
		got, err := managedRegistryAuth(path, "registry.test")
		if err != nil || got != auth {
			t.Fatalf("shared auth parser was not used: %v", err)
		}
		if _, err := managedRegistryAuth(path, "other.test"); err == nil || strings.Contains(err.Error(), auth) {
			t.Fatalf("missing credential did not fail safely: %v", err)
		}
	}
}

func TestManagedDockerAuthsSelectsOnlyConfiguredRegistries(t *testing.T) {
	publisher := base64.StdEncoding.EncodeToString([]byte("publisher:test-password"))
	reader := base64.StdEncoding.EncodeToString([]byte("reader:test-password"))
	unused := base64.StdEncoding.EncodeToString([]byte("unused:test-password"))
	path := writeManagedAuthFixture(t, fmt.Sprintf(
		`{"auths":{"publish.test":{"auth":%q},"source.test":{"auth":%q},"unused.test":{"auth":%q}}}`,
		publisher, reader, unused))
	profile := config.ManagedRuntimeProfile{Registry: "publish.test", RegistryAuthFile: path}
	auths, err := managedDockerAuths(profile)
	if err != nil || len(auths) != 1 || auths["publish.test"]["auth"] != publisher {
		t.Fatalf("publication-only config: %v", err)
	}
	original := profileFingerprint(profile)
	profile.SourceRegistryAuthFiles = map[string]string{"source.test": path}
	auths, err = managedDockerAuths(profile)
	if err != nil || len(auths) != 2 || auths["publish.test"]["auth"] != publisher || auths["source.test"]["auth"] != reader {
		t.Fatalf("explicit source config: %v", err)
	}
	if profileFingerprint(profile) != original {
		t.Fatal("source authentication changed the checkpoint fingerprint")
	}
}

func TestManagedDockerAuthsRejectsInvalidSources(t *testing.T) {
	auth := base64.StdEncoding.EncodeToString([]byte("publisher:test-password"))
	path := writeManagedAuthFixture(t, fmt.Sprintf(`{"publish.test":{"auth":%q},"repo.test/team":{"auth":%q}}`, auth, auth))
	for _, tc := range []struct {
		host, path, message string
	}{
		{"publish.test", path, "already configured"},
		{"source.test/team", path, "invalid managed source Registry configuration"},
		{"https://index.docker.io/v1/", path, "invalid managed source Registry configuration"},
		{"source.test", "relative.json", "invalid managed source Registry configuration"},
		{"missing.test", path, "credential is unavailable"},
		{"repo.test", path, "credential is unavailable"},
	} {
		profile := config.ManagedRuntimeProfile{
			Registry: "publish.test", RegistryAuthFile: path,
			SourceRegistryAuthFiles: map[string]string{tc.host: tc.path},
		}
		if auths, err := managedDockerAuths(profile); err == nil || auths != nil || !strings.Contains(err.Error(), tc.message) {
			t.Fatalf("invalid source %q: %v", tc.host, err)
		}
	}
}

func TestManagedDockerAuthsUseBuildxDockerHubKey(t *testing.T) {
	t.Setenv("DOCKER_AUTH_CONFIG", "")
	const buildxDockerHubKey = "https://index.docker.io/v1/"
	publisher := base64.StdEncoding.EncodeToString([]byte("publisher:test-password"))
	publishPath := writeManagedAuthFixture(t, fmt.Sprintf(`{"publish.test":{"auth":%q}}`, publisher))
	reader := base64.StdEncoding.EncodeToString([]byte("reader:test:password"))
	for _, key := range []string{buildxDockerHubKey, "docker.io", "registry-1.docker.io"} {
		sourcePath := writeManagedAuthFixture(t, fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, key, reader))
		for _, host := range []string{"docker.io", "index.docker.io", "registry-1.docker.io"} {
			t.Run(key+"/"+host, func(t *testing.T) {
				profile := config.ManagedRuntimeProfile{
					Registry: "publish.test", RegistryAuthFile: publishPath,
					SourceRegistryAuthFiles: map[string]string{host: sourcePath},
				}
				auths, err := managedDockerAuths(profile)
				if err != nil || len(auths) != 2 {
					t.Fatalf("Docker Hub source config: %v", err)
				}
				data, err := json.Marshal(map[string]any{"auths": auths})
				if err != nil {
					t.Fatal(err)
				}
				cfg, err := dockerconfig.LoadFromReader(bytes.NewReader(data))
				if err != nil {
					t.Fatal("Docker CLI failed to load generated auth config")
				}
				sourceAuth, err := cfg.GetAuthConfig(buildxDockerHubKey)
				if err != nil || sourceAuth.Username != "reader" || sourceAuth.Password != "test:password" {
					t.Fatal("Buildx's Docker Hub key did not select the source credential")
				}
				publisherAuth, err := cfg.GetAuthConfig("publish.test")
				if err != nil || publisherAuth.Username != "publisher" {
					t.Fatal("Docker CLI did not find the publisher credential")
				}
			})
		}
	}
}

func TestManagedDockerAuthsMatchDockerLoginAfterRotation(t *testing.T) {
	t.Setenv("DOCKER_AUTH_CONFIG", "")
	const publisher = "builds.example.test"
	const source = "harbor.example.test"
	const sourceWithPort = source + ":5443"
	logins := []struct {
		key, legacyKey, username string
	}{
		{publisher, "https://" + publisher + "/v1/", "publisher"},
		{source, "https://" + source + "/v1/", "reader"},
		{sourceWithPort, "https://" + sourceWithPort + "/v1/", "reader-with-port"},
		{"https://index.docker.io/v1/", "index.docker.io", "hub-reader"},
	}
	entries := make(map[string]map[string]string)
	legacy := base64.StdEncoding.EncodeToString([]byte("legacy:old-test-token"))
	for _, login := range logins {
		current := base64.StdEncoding.EncodeToString([]byte(login.username + ":new-test-token"))
		entries[login.key] = map[string]string{"auth": current}
		entries[login.legacyKey] = map[string]string{"auth": legacy}
	}
	input, err := json.Marshal(map[string]any{"auths": entries})
	if err != nil {
		t.Fatal(err)
	}
	operator, err := dockerconfig.LoadFromReader(bytes.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}

	path := writeManagedAuthFixture(t, string(input))
	profile := config.ManagedRuntimeProfile{
		Registry:         publisher,
		RegistryAuthFile: path,
		SourceRegistryAuthFiles: map[string]string{
			source:            path,
			sourceWithPort:    path,
			"index.docker.io": path,
		},
	}
	auths, err := managedDockerAuths(profile)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"auths": auths})
	if err != nil {
		t.Fatal(err)
	}
	generated, err := dockerconfig.LoadFromReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for _, login := range logins {
		t.Run(login.username, func(t *testing.T) {
			want, err := operator.GetAuthConfig(login.key)
			if err != nil || want.Username != login.username {
				t.Fatal("operator config did not select the current login")
			}
			got, err := generated.GetAuthConfig(login.key)
			if err != nil || got.Username != want.Username || got.Password != want.Password {
				t.Fatal("managed build did not select the same login as Docker CLI")
			}
		})
	}
}

func TestManagedDockerAuthsRejectDuplicateDockerHubAuthorities(t *testing.T) {
	auth := base64.StdEncoding.EncodeToString([]byte("publisher:test-password"))
	path := writeManagedAuthFixture(t, fmt.Sprintf(`{"https://index.docker.io/v1/":{"auth":%q},"publish.test":{"auth":%q}}`, auth, auth))
	for _, profile := range []config.ManagedRuntimeProfile{
		{
			Registry: "docker.io", RegistryAuthFile: path,
			SourceRegistryAuthFiles: map[string]string{"registry-1.docker.io": path},
		},
		{
			Registry: "publish.test", RegistryAuthFile: path,
			SourceRegistryAuthFiles: map[string]string{"docker.io": path, "index.docker.io": path},
		},
	} {
		auths, err := managedDockerAuths(profile)
		if err == nil || auths != nil || !strings.Contains(err.Error(), "already configured") {
			t.Fatalf("duplicate authority did not fail safely: %v", err)
		}
	}
}

func TestManagedRuntimeRejectsInvalidSourceCredentialsBeforeCreatingCollection(t *testing.T) {
	publisher := base64.StdEncoding.EncodeToString([]byte("publisher:test-password"))
	legacy := base64.StdEncoding.EncodeToString([]byte("legacy:old-test-token"))
	const malformed = "base64-encoded username:password"
	for _, tc := range []struct {
		auth, message string
	}{
		{"", "credential is unavailable"},
		{"invalid-base64", malformed},
		{base64.StdEncoding.EncodeToString([]byte("missing-separator")), malformed},
		{base64.StdEncoding.EncodeToString([]byte(":missing-user")), malformed},
	} {
		path := writeManagedAuthFixture(t, fmt.Sprintf(
			`{"auths":{"publish.test":{"auth":%q},"harbor.test":{"auth":%q},"https://harbor.test/v1/":{"auth":%q}}}`, publisher, tc.auth, legacy))
		h := managedTestService(t)
		profile := h.config.ManagedRuntimeProfiles["compose-v1"]
		profile.Registry = "publish.test"
		profile.RegistryAuthFile = path
		profile.SourceRegistryAuthFiles = map[string]string{"harbor.test": path}
		h.config.ManagedRuntimeProfiles["compose-v1"] = profile

		request := &runtime.StartRequest{
			Runtime:                 config.RuntimeNameRunsc,
			WritableLayerLimitBytes: 8192 << 20,
			ExtraConfig:             `{"managedRuntimeProfile":"compose-v1"}`,
			Labels:                  map[string]string{"adx.tenant_id": "allowed"},
		}
		cleanup, err := h.prepareManagedRuntime(context.Background(), request, "")
		if cleanup != nil {
			cleanup()
			t.Fatal("invalid credentials created a managed runtime")
		}
		if err == nil || !strings.Contains(err.Error(), tc.message) {
			t.Fatalf("invalid source credential did not yield %q", tc.message)
		}
		for _, value := range []string{tc.auth, publisher, legacy} {
			if value != "" && strings.Contains(err.Error(), value) {
				t.Fatal("validation error exposed a credential")
			}
		}
		for _, part := range []string{"collections", "guests", "records"} {
			entries, err := os.ReadDir(filepath.Join(h.config.ManagedRuntimeRoot, part))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("invalid credentials left state in %s", part)
			}
		}
	}
}

func TestManagedProfileAuthorizationPrecedesFilesystemChanges(t *testing.T) {
	h := managedTestService(t)
	_, err := h.prepareManagedRuntime(context.Background(), &runtime.StartRequest{Runtime: "runsc", ExtraConfig: `{"managedRuntimeProfile":"compose-v1"}`, Labels: map[string]string{"adx.tenant_id": "other"}}, "")
	if !errors.Is(err, errord.ErrPermissionDenied) {
		t.Fatalf("authorization: %v", err)
	}
	entries, _ := os.ReadDir(h.config.ManagedRuntimeRoot)
	if len(entries) != 0 {
		t.Fatal("denied profile changed node state")
	}
}

func TestRejectIncompleteDinDBuild(t *testing.T) {
	for _, dind := range []bool{false, true} {
		h := managedTestService(t)
		p := h.config.ManagedRuntimeProfiles["compose-v1"]
		p.DinD, p.DinDBuild = dind, true
		if dind {
			p.BuildkitEndpoint = ""
		}
		h.config.ManagedRuntimeProfiles["compose-v1"] = p
		_, err := h.prepareManagedRuntime(t.Context(), &runtime.StartRequest{
			ExtraConfig: `{"managedRuntimeProfile":"compose-v1"}`, Runtime: "runsc",
			Labels: map[string]string{"adx.tenant_id": "allowed"}, WritableLayerLimitBytes: 8192 << 20,
		}, "")
		if err == nil || !strings.Contains(err.Error(), "dind_build requires") {
			t.Fatalf("unexpected dind_build validation result: %v", err)
		}
	}
}

func TestManagedProfileCannotOverridePlatformMountsOrUpper(t *testing.T) {
	for _, request := range []*runtime.StartRequest{
		{ExtraConfig: `{"managedRuntimeProfile":"compose-v1"}`, Mounts: []*runtime.Mount{{Target: "/opt/akernel-images", Source: &runtime.Mount_HostPath{HostPath: "/etc"}}}},
		{ExtraConfig: `{"managedRuntimeProfile":"compose-v1","fileBackedTmpfsMounts":[]}`},
	} {
		h := managedTestService(t)
		request.Runtime = "runsc"
		request.WritableLayerLimitBytes = 8192 << 20
		request.Labels = map[string]string{"adx.tenant_id": "allowed"}
		if _, err := h.prepareManagedRuntime(context.Background(), request, ""); err == nil {
			t.Fatal("platform profile override accepted")
		}
	}
}

func TestManagedCheckpointRejectsForeignOrChangedProfile(t *testing.T) {
	h := managedTestService(t)
	directory := t.TempDir()
	saved := managedCheckpoint{CollectionID: strings.Repeat("a", 32), TenantID: "foreign", Profile: "compose-v1", ProfileDigest: profileFingerprint(h.config.ManagedRuntimeProfiles["compose-v1"])}
	data, _ := json.Marshal(saved)
	if err := os.WriteFile(filepath.Join(directory, managedCheckpointFile), data, 0600); err != nil {
		t.Fatal(err)
	}
	req := &runtime.StartRequest{Runtime: "runsc", WritableLayerLimitBytes: 8192 << 20, ExtraConfig: `{"managedRuntimeProfile":"compose-v1"}`, Labels: map[string]string{"adx.tenant_id": "allowed"}}
	if _, err := h.prepareManagedRuntime(context.Background(), req, directory); err == nil {
		t.Fatal("cross-tenant collection restored")
	}
	req.ExtraConfig = ""
	if _, err := h.prepareManagedRuntime(context.Background(), req, directory); err == nil {
		t.Fatal("managed snapshot restored without profile")
	}
}

func TestPlainSandboxDoesNotAcquireManagedConfiguration(t *testing.T) {
	h := managedTestService(t)
	req := &runtime.StartRequest{Runtime: "runsc"}
	rollback, err := h.prepareManagedRuntime(context.Background(), req, "")
	if err != nil || rollback != nil || len(req.Mounts) != 0 {
		t.Fatalf("plain sandbox changed: %v", err)
	}
}

func TestManagedCheckpointReusesAuthorizedCollectionWithoutFreshMounts(t *testing.T) {
	h := managedTestService(t)
	id := strings.Repeat("a", 32)
	root := h.config.ManagedRuntimeRoot
	profile := h.config.ManagedRuntimeProfiles["compose-v1"]
	saved := managedCheckpoint{CollectionID: id, TenantID: "allowed", Profile: "compose-v1", ProfileDigest: profileFingerprint(profile)}
	directory := t.TempDir()
	if err := writePrivateJSON(filepath.Join(directory, managedCheckpointFile), saved, 0600); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"records", filepath.Join("collections", id), filepath.Join("guests", id)} {
		if err := os.MkdirAll(filepath.Join(root, part), 0700); err != nil {
			t.Fatal(err)
		}
	}
	record := managedRecord{CollectionID: id, TenantID: saved.TenantID, Profile: saved.Profile, ProfileDigest: saved.ProfileDigest}
	if err := writePrivateJSON(filepath.Join(root, "records", id+".json"), record, 0600); err != nil {
		t.Fatal(err)
	}
	// Current authorization and fresh-build credentials can change independently.
	profile.AllowedTenants = []string{"new-tenant", "allowed"}
	profile.SourceRegistryAuthFiles = map[string]string{"docker.io": filepath.Join(t.TempDir(), "absent.json")}
	h.config.ManagedRuntimeProfiles["compose-v1"] = profile
	req := &runtime.StartRequest{Runtime: "runsc", WritableLayerLimitBytes: 8192 << 20, ExtraConfig: `{"managedRuntimeProfile":"compose-v1"}`, Labels: map[string]string{"adx.tenant_id": "allowed"}}
	rollback, err := h.prepareManagedRuntime(context.Background(), req, directory)
	if err != nil {
		t.Fatal(err)
	}
	rollback()
	if req.Labels[managedCollectionLabel] != id || len(req.Mounts) != 4 || req.Rootfs.GetImageUrl() != profile.Image {
		t.Fatal("restore did not rebind the authorized runtime")
	}
	if _, err := os.Stat(filepath.Join(root, "records", id+".json")); err != nil {
		t.Fatal("failed restore rollback destroyed retained snapshot collection")
	}
	profile.AllowedTenants = []string{"new-tenant"}
	h.config.ManagedRuntimeProfiles["compose-v1"] = profile
	denied := &runtime.StartRequest{Runtime: "runsc", WritableLayerLimitBytes: 8192 << 20, ExtraConfig: `{"managedRuntimeProfile":"compose-v1"}`, Labels: map[string]string{"adx.tenant_id": "allowed"}}
	if _, err := h.prepareManagedRuntime(context.Background(), denied, directory); !errors.Is(err, errord.ErrPermissionDenied) {
		t.Fatalf("revoked tenant restored: %v", err)
	}
}

func TestManagedStorageFloorBeforeFilesystemChanges(t *testing.T) {
	for _, total := range []uint64{0, 4096, 4097, 8191} {
		h := managedTestService(t)
		req := &runtime.StartRequest{Runtime: "runsc", WritableLayerLimitBytes: total << 20, ExtraConfig: `{"managedRuntimeProfile":"compose-v1"}`, Labels: map[string]string{"adx.tenant_id": "allowed"}}
		_, err := h.prepareManagedRuntime(context.Background(), req, "")
		if err == nil || !strings.Contains(err.Error(), "8192 MiB") {
			t.Fatalf("total %d: %v", total, err)
		}
		entries, _ := os.ReadDir(h.config.ManagedRuntimeRoot)
		if len(entries) != 0 {
			t.Fatal("storage rejection changed node state")
		}
	}
}

func TestManagedFingerprintStillRejectsRuntimeChanges(t *testing.T) {
	p := managedTestService(t).config.ManagedRuntimeProfiles["compose-v1"]
	original := profileFingerprint(p)
	for _, change := range []func(*config.ManagedRuntimeProfile){
		func(p *config.ManagedRuntimeProfile) { p.Image += "changed" },
		func(p *config.ManagedRuntimeProfile) { p.BootstrapRoot += "changed" },
		func(p *config.ManagedRuntimeProfile) { p.WritableMB++ },
		func(p *config.ManagedRuntimeProfile) { p.MinimumRootMB = 8192 },
	} {
		changed := p
		change(&changed)
		if profileFingerprint(changed) == original {
			t.Fatal("runtime change retained compatibility fingerprint")
		}
	}
}
