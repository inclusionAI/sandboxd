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

package runsc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestParseRunscVersionOutput(t *testing.T) {
	cases := []struct {
		name        string
		output      string
		wantVersion string
		wantProfile ProtocolProfile
		wantMatched bool
	}{
		{
			name:        "akernel-1012",
			output:      "runsc version release-20261012.0-akernel.11\nspec: 1.1.0-rc.1\n",
			wantVersion: "release-20261012.0-akernel.11",
			wantProfile: ProtocolV1,
			wantMatched: true,
		},
		{
			name:        "leading-banner-before-version-line",
			output:      "WARNING: experimental feature enabled\nrunsc version release-20261012.0-akernel.11\nspec: 1.1.0-rc.1\n",
			wantVersion: "release-20261012.0-akernel.11",
			wantProfile: ProtocolV1,
			wantMatched: true,
		},
		{
			name:        "boundary-v1-max",
			output:      "runsc version release-20261207.4\nspec: 1.1.0-rc.1\n",
			wantVersion: "release-20261207.4",
			wantProfile: ProtocolV1,
			wantMatched: true,
		},
		{
			name:        "boundary-v2-min",
			output:      "runsc version release-20261208.0\n",
			wantVersion: "release-20261208.0",
			wantProfile: ProtocolV2,
			wantMatched: true,
		},
		{
			name:        "v2-1214",
			output:      "runsc version release-20261214.0\nspec: 1.1.0-rc.1\n",
			wantVersion: "release-20261214.0",
			wantProfile: ProtocolV2,
			wantMatched: true,
		},
		{
			name:        "boundary-v2-max",
			output:      "runsc version release-20261220.9\n",
			wantVersion: "release-20261220.9",
			wantProfile: ProtocolV2,
			wantMatched: true,
		},
		{
			name:        "boundary-v3-min",
			output:      "runsc version release-20261221.0\n",
			wantVersion: "release-20261221.0",
			wantProfile: ProtocolV3,
			wantMatched: true,
		},
		{
			name:        "v3-1222-akernel",
			output:      "runsc version release-20261222.0-akernel.1\nspec: 1.1.0-rc.1\n",
			wantVersion: "release-20261222.0-akernel.1",
			wantProfile: ProtocolV3,
			wantMatched: true,
		},
		{
			name:        "future-release",
			output:      "runsc version release-20270315.2\n",
			wantVersion: "release-20270315.2",
			wantProfile: ProtocolV3,
			wantMatched: true,
		},
		{
			name:        "dev-version-missing",
			output:      "runsc version VERSION_MISSING\nspec: 1.1.0-rc.1\n",
			wantVersion: "VERSION_MISSING",
			wantProfile: ProtocolV3,
			wantMatched: false,
		},
		{
			name:        "custom-dev-build",
			output:      "runsc version dev-ad09b3f\n",
			wantVersion: "dev-ad09b3f",
			wantProfile: ProtocolV3,
			wantMatched: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			version, profile, matched := parseRunscVersionOutput(tc.output)
			if version != tc.wantVersion || profile != tc.wantProfile || matched != tc.wantMatched {
				t.Fatalf("parseRunscVersionOutput(%q) = (%q, %q, %t), want (%q, %q, %t)",
					tc.output, version, profile, matched, tc.wantVersion, tc.wantProfile, tc.wantMatched)
			}
		})
	}
}

func TestDetectProtocolCachingAndInvalidation(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	countFile := filepath.Join(dir, "calls")
	envFile := filepath.Join(dir, "env")
	t.Setenv("GVISOR_SIDECAR_BINARIES_DIR", "/stale/sidecars")

	writeFakeRunsc := func(versionLine string) {
		t.Helper()
		script := "#!/bin/sh\n" +
			"printf 'x' >> " + countFile + "\n" +
			"env > " + envFile + "\n" +
			"printf '%s\\nspec: 1.1.0-rc.1\\n' '" + versionLine + "'\n"
		if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}

	writeFakeRunsc("runsc version release-20261012.0-akernel.11")
	p1, err := detectProtocolInfo(context.Background(), binary, ProtocolAuto)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Profile != ProtocolV1 {
		t.Fatalf("first probe profile = %q, want %q", p1.Profile, ProtocolV1)
	}

	// Verify GVISOR_SIDECAR_BINARIES_DIR was stripped during probe.
	envData, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(envData), gvisorSidecarBinariesDirEnvPrefix) {
		t.Fatalf("probe inherited GVISOR_SIDECAR_BINARIES_DIR: %s", envData)
	}

	// Second call hits cache with zero additional forks.
	p2, err := detectProtocolInfo(context.Background(), binary, ProtocolAuto)
	if err != nil {
		t.Fatal(err)
	}
	if p2.Profile != ProtocolV1 {
		t.Fatalf("cached probe profile = %q, want %q", p2.Profile, ProtocolV1)
	}
	calls, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 fork on cache hit, got %d", len(calls))
	}

	// Updating binary with new mtime invalidates cache and detects v3.
	writeFakeRunsc("runsc version release-20261222.0-akernel.1")
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(binary, future, future); err != nil {
		t.Fatal(err)
	}
	p3, err := detectProtocolInfo(context.Background(), binary, ProtocolAuto)
	if err != nil {
		t.Fatal(err)
	}
	if p3.Profile != ProtocolV3 {
		t.Fatalf("updated probe profile = %q, want %q", p3.Profile, ProtocolV3)
	}
	calls, err = os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 forks after mtime change, got %d", len(calls))
	}
}

func TestProbeRunscBinaryIgnoresStderrNoise(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	script := "#!/bin/sh\n" +
		"printf 'WARNING: noisy stderr message\\n' >&2\n" +
		"printf 'runsc version release-20261012.0-akernel.11\\nspec: 1.1.0-rc.1\\n'\n"
	if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	info, err := probeRunscBinary(context.Background(), binary)
	if err != nil {
		t.Fatal(err)
	}
	if info.Profile != ProtocolV1 {
		t.Fatalf("profile = %q, want %q (stderr noise must not trigger v3 fallback)", info.Profile, ProtocolV1)
	}
	if info.Version != "release-20261012.0-akernel.11" {
		t.Fatalf("version = %q, want release-20261012.0-akernel.11", info.Version)
	}
}

func TestProbeRunscBinaryTimeoutReturnsDeadlineExceeded(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")
	origTimeout := protocolProbeTimeout
	protocolProbeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { protocolProbeTimeout = origTimeout })

	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexec sleep 5\n"), 0755); err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	_, err := probeRunscBinary(context.Background(), binary)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("probe error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("probe timeout took %s", elapsed)
	}
}

func TestDetectProtocolDevBuildDefaultsToV3WithWarning(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'runsc version dev-local'\n"), 0755); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	origOut := logrus.StandardLogger().Out
	origLevel := logrus.GetLevel()
	logrus.SetOutput(&buf)
	logrus.SetLevel(logrus.WarnLevel)
	t.Cleanup(func() {
		logrus.SetOutput(origOut)
		logrus.SetLevel(origLevel)
	})

	info, err := detectProtocolInfo(context.Background(), binary, ProtocolAuto)
	if err != nil {
		t.Fatal(err)
	}
	if info.Profile != ProtocolV3 {
		t.Fatalf("dev build profile = %q, want %q", info.Profile, ProtocolV3)
	}
	if !strings.Contains(buf.String(), "defaulting to latest protocol profile") ||
		!strings.Contains(buf.String(), "SANDBOXD_RUNSC_PROTOCOL=v1|v2|v3") {
		t.Fatalf("expected warning log with override hint for unparseable version, got %q", buf.String())
	}
}

func TestDetectProtocolOverrides(t *testing.T) {
	missingBinary := filepath.Join(t.TempDir(), "does-not-exist")

	// Explicit option override does not invoke binary.
	for _, tc := range []struct {
		override ProtocolProfile
		want     ProtocolProfile
	}{
		{override: ProtocolV1, want: ProtocolV1},
		{override: ProtocolV2, want: ProtocolV2},
		{override: ProtocolV3, want: ProtocolV3},
		{override: "V2", want: ProtocolV2},
	} {
		t.Setenv(runscProtocolEnv, "v1")
		got, err := detectProtocolInfo(context.Background(), missingBinary, tc.override)
		if err != nil || got.Profile != tc.want {
			t.Fatalf("detectProtocolInfo(override=%q) = (%+v, %v), want (%q, nil)", tc.override, got, err, tc.want)
		}
	}

	// Environment override is case-insensitive and honored when option is auto/empty.
	for _, tc := range []struct {
		env  string
		want ProtocolProfile
	}{
		{env: "v1", want: ProtocolV1},
		{env: "V2", want: ProtocolV2},
		{env: "v3", want: ProtocolV3},
	} {
		t.Setenv(runscProtocolEnv, tc.env)
		got, err := detectProtocolInfo(context.Background(), missingBinary, ProtocolAuto)
		if err != nil || got.Profile != tc.want {
			t.Fatalf("detectProtocolInfo(env=%q) = (%+v, %v), want (%q, nil)", tc.env, got, err, tc.want)
		}
	}

	// auto falls through to probing.
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'runsc version release-20261214.0'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(runscProtocolEnv, "AUTO")
	got, err := detectProtocolInfo(context.Background(), binary, "auto")
	if err != nil || got.Profile != ProtocolV2 {
		t.Fatalf("detectProtocolInfo(auto) = (%+v, %v), want (%q, nil)", got, err, ProtocolV2)
	}

	// Invalid overrides fail explicitly.
	t.Setenv(runscProtocolEnv, "")
	if _, err := detectProtocolInfo(context.Background(), binary, "v99"); err == nil {
		t.Fatal("expected error for invalid option override")
	}
	t.Setenv(runscProtocolEnv, "invalid")
	if _, err := detectProtocolInfo(context.Background(), binary, ProtocolAuto); err == nil {
		t.Fatal("expected error for invalid env override")
	}
}

func testFileSHA256(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestProtocolOverrideHotPathNonBlockingAndIdentityProbe(t *testing.T) {
	t.Run("hot_path_override_does_not_probe_uncached_binary", func(t *testing.T) {
		t.Setenv(runscProtocolEnv, "")
		dir := t.TempDir()
		countFile := filepath.Join(dir, "calls")
		slowBinary := filepath.Join(dir, "runsc-slow")
		script := "#!/bin/sh\nprintf 'x' >> " + countFile + "\nexec sleep 5\n"
		if err := os.WriteFile(slowBinary, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}

		client := NewClientWithOptions(slowBinary, dir, Options{ProtocolProfile: ProtocolV1})
		started := time.Now()
		profile, err := client.resolveProtocol(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if profile != ProtocolV1 {
			t.Fatalf("resolveProtocol = %q, want %q", profile, ProtocolV1)
		}
		if elapsed := time.Since(started); elapsed > time.Second {
			t.Fatalf("override hot path blocked for %s", elapsed)
		}
		if _, statErr := os.Stat(countFile); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("override hot path should not fork uncached binary, stat err=%v", statErr)
		}
	})

	t.Run("env_override_populates_identity_and_caches_probe", func(t *testing.T) {
		t.Setenv(runscProtocolEnv, "v3")
		dir := t.TempDir()
		countFile := filepath.Join(dir, "calls")
		binary := filepath.Join(dir, "runsc")
		script := "#!/bin/sh\nprintf 'x' >> " + countFile + "\nprintf 'runsc version release-20261012.0-akernel.10-1-ga850a1b65ee4\\nspec: 1.1.0-rc.1\\n'\n"
		if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		archiveDigestUpper := strings.Repeat("AB", 64)
		if err := os.WriteFile(filepath.Join(dir, gvisorVersionFileName), []byte("release-20261012.0-akernel.11\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, gvisorArchiveSHA512FileName), []byte(archiveDigestUpper+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		wantSHA256 := testFileSHA256(t, binary)

		client := NewClient(binary, dir)
		info, err := client.RuntimeProtocolInfo(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info.Profile != ProtocolV3 {
			t.Fatalf("Profile = %q, want %q", info.Profile, ProtocolV3)
		}
		if info.Version != "release-20261012.0-akernel.10-1-ga850a1b65ee4" {
			t.Fatalf("Version = %q, want release-20261012.0-akernel.10-1-ga850a1b65ee4", info.Version)
		}
		if info.VersionID != "release-20261012.0-akernel.11" {
			t.Fatalf("VersionID = %q, want release-20261012.0-akernel.11", info.VersionID)
		}
		if info.RunscSHA256 != wantSHA256 {
			t.Fatalf("RunscSHA256 = %q, want %q", info.RunscSHA256, wantSHA256)
		}
		if info.ArchiveSHA512 != strings.ToLower(archiveDigestUpper) {
			t.Fatalf("ArchiveSHA512 = %q, want %q", info.ArchiveSHA512, strings.ToLower(archiveDigestUpper))
		}

		// Second call reuses cache with zero extra forks.
		info2, err := client.RuntimeProtocolInfo(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info2 != info {
			t.Fatalf("second RuntimeProtocolInfo = %+v, want %+v", info2, info)
		}
		calls, err := os.ReadFile(countFile)
		if err != nil {
			t.Fatal(err)
		}
		if len(calls) != 1 {
			t.Fatalf("expected 1 total fork, got %d", len(calls))
		}
	})

	t.Run("override_version_probe_failure_preserves_profile_and_identity", func(t *testing.T) {
		t.Setenv(runscProtocolEnv, "v3")
		dir := t.TempDir()
		binary := filepath.Join(dir, "runsc-fail")
		if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'boom' >&2\nexit 1\n"), 0755); err != nil {
			t.Fatal(err)
		}
		archiveDigest := strings.Repeat("cd", 64)
		if err := os.WriteFile(filepath.Join(dir, gvisorVersionFileName), []byte("release-20261012.0-akernel.11\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, gvisorArchiveSHA512FileName), []byte(archiveDigest+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		wantSHA256 := testFileSHA256(t, binary)

		var buf bytes.Buffer
		origOut := logrus.StandardLogger().Out
		origLevel := logrus.GetLevel()
		logrus.SetOutput(&buf)
		logrus.SetLevel(logrus.WarnLevel)
		t.Cleanup(func() {
			logrus.SetOutput(origOut)
			logrus.SetLevel(origLevel)
		})

		client := NewClient(binary, dir)
		info, err := client.RuntimeProtocolInfo(context.Background())
		if err != nil {
			t.Fatalf("expected nil error on probe failure under override, got %v", err)
		}
		if info.Profile != ProtocolV3 {
			t.Fatalf("Profile = %q, want %q", info.Profile, ProtocolV3)
		}
		if info.Version != "" {
			t.Fatalf("Version = %q, want empty", info.Version)
		}
		if info.RunscSHA256 != wantSHA256 {
			t.Fatalf("RunscSHA256 = %q, want %q", info.RunscSHA256, wantSHA256)
		}
		if info.VersionID != "release-20261012.0-akernel.11" {
			t.Fatalf("VersionID = %q, want release-20261012.0-akernel.11", info.VersionID)
		}
		if info.ArchiveSHA512 != archiveDigest {
			t.Fatalf("ArchiveSHA512 = %q, want %q", info.ArchiveSHA512, archiveDigest)
		}
		if !strings.Contains(buf.String(), "probe runsc version under protocol override") {
			t.Fatalf("expected warning log on override probe failure, got %q", buf.String())
		}
	})

	t.Run("override_version_probe_timeout_preserves_profile_and_identity", func(t *testing.T) {
		t.Setenv(runscProtocolEnv, "")
		origTimeout := protocolProbeTimeout
		protocolProbeTimeout = 100 * time.Millisecond
		t.Cleanup(func() { protocolProbeTimeout = origTimeout })

		dir := t.TempDir()
		binary := filepath.Join(dir, "runsc-timeout")
		if err := os.WriteFile(binary, []byte("#!/bin/sh\nexec sleep 5\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, gvisorVersionFileName), []byte("release-20261222.0-akernel.1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		wantSHA256 := testFileSHA256(t, binary)

		client := NewClientWithOptions(binary, dir, Options{ProtocolProfile: ProtocolV2})
		info, err := client.RuntimeProtocolInfo(context.Background())
		if err != nil {
			t.Fatalf("expected nil error on probe timeout under override, got %v", err)
		}
		if info.Profile != ProtocolV2 {
			t.Fatalf("Profile = %q, want %q", info.Profile, ProtocolV2)
		}
		if info.Version != "" {
			t.Fatalf("Version = %q, want empty", info.Version)
		}
		if info.RunscSHA256 != wantSHA256 {
			t.Fatalf("RunscSHA256 = %q, want %q", info.RunscSHA256, wantSHA256)
		}
		if info.VersionID != "release-20261222.0-akernel.1" {
			t.Fatalf("VersionID = %q, want release-20261222.0-akernel.1", info.VersionID)
		}
	})
}

func TestAdjacentGVisorIdentityValidation(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")

	t.Run("symlink_and_invalid_metadata_ignored", func(t *testing.T) {
		dir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside")
		if err := os.WriteFile(outside, []byte("release-20261012.0-akernel.11\n"), 0644); err != nil {
			t.Fatal(err)
		}
		outsideSHA := filepath.Join(t.TempDir(), "outside-sha")
		if err := os.WriteFile(outsideSHA, []byte(strings.Repeat("a", 128)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		versionPath := filepath.Join(dir, gvisorVersionFileName)
		shaPath := filepath.Join(dir, gvisorArchiveSHA512FileName)

		// Symlinks must be rejected.
		if err := os.Symlink(outside, versionPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideSHA, shaPath); err != nil {
			t.Fatal(err)
		}
		if got := readGVisorVersionID(versionPath); got != "" {
			t.Fatalf("symlink version_id = %q, want empty", got)
		}
		if got := readGVisorArchiveSHA512(shaPath); got != "" {
			t.Fatalf("symlink archive_sha512 = %q, want empty", got)
		}
		_ = os.Remove(versionPath)
		_ = os.Remove(shaPath)

		// Directory must be rejected.
		if err := os.Mkdir(versionPath, 0755); err != nil {
			t.Fatal(err)
		}
		if got := readGVisorVersionID(versionPath); got != "" {
			t.Fatalf("directory version_id = %q, want empty", got)
		}
		_ = os.Remove(versionPath)

		// Invalid version_id contents (illegal chars, multiline, overlength, empty).
		for _, content := range []string{
			"",
			"   \n",
			"release 1\n",
			"release-1;id\n",
			"release-1/sub\n",
			"release-1\nrelease-2\n",
			strings.Repeat("a", 129) + "\n",
			strings.Repeat("a", 300) + "\n",
		} {
			if err := os.WriteFile(versionPath, []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
			if got := readGVisorVersionID(versionPath); got != "" {
				t.Fatalf("invalid version_id(%q) = %q, want empty", content, got)
			}
		}

		// Boundary 128-char valid version_id is accepted.
		valid128 := strings.Repeat("a", 128)
		if err := os.WriteFile(versionPath, []byte(valid128+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if got := readGVisorVersionID(versionPath); got != valid128 {
			t.Fatalf("128-char version_id = %q, want %q", got, valid128)
		}

		// Invalid archive_sha512 contents.
		for _, content := range []string{
			"",
			strings.Repeat("a", 127) + "\n",
			strings.Repeat("a", 129) + "\n",
			strings.Repeat("g", 128) + "\n",
			strings.Repeat("a", 64) + "\n" + strings.Repeat("a", 64) + "\n",
		} {
			if err := os.WriteFile(shaPath, []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
			if got := readGVisorArchiveSHA512(shaPath); got != "" {
				t.Fatalf("invalid archive_sha512(%q) = %q, want empty", content, got)
			}
		}
	})

	t.Run("realpath_resolution_and_fresh_metadata_read", func(t *testing.T) {
		realDir := t.TempDir()
		linkDir := t.TempDir()
		countFile := filepath.Join(realDir, "calls")
		realBinary := filepath.Join(realDir, "runsc")
		script := "#!/bin/sh\nprintf 'x' >> " + countFile + "\nprintf 'runsc version release-20261012.0-akernel.10-1-ga850a1b65ee4\\n'\n"
		if err := os.WriteFile(realBinary, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		linkBinary := filepath.Join(linkDir, "runsc")
		if err := os.Symlink(realBinary, linkBinary); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, gvisorVersionFileName), []byte("release-20261012.0-akernel.11\n"), 0644); err != nil {
			t.Fatal(err)
		}
		// Put a decoy file in linkDir; it must NOT be used.
		if err := os.WriteFile(filepath.Join(linkDir, gvisorVersionFileName), []byte("wrong-link-dir\n"), 0644); err != nil {
			t.Fatal(err)
		}

		client := NewClient(linkBinary, t.TempDir())
		info1, err := client.RuntimeProtocolInfo(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info1.VersionID != "release-20261012.0-akernel.11" {
			t.Fatalf("VersionID = %q, want release-20261012.0-akernel.11", info1.VersionID)
		}
		if info1.RunscSHA256 != testFileSHA256(t, realBinary) {
			t.Fatalf("RunscSHA256 mismatch")
		}

		// Update .gvisor-version without touching runsc binary: must refresh without re-forking.
		if err := os.WriteFile(filepath.Join(realDir, gvisorVersionFileName), []byte("release-20261012.0-akernel.12+hotfix\n"), 0644); err != nil {
			t.Fatal(err)
		}
		info2, err := client.RuntimeProtocolInfo(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info2.VersionID != "release-20261012.0-akernel.12+hotfix" {
			t.Fatalf("refreshed VersionID = %q, want release-20261012.0-akernel.12+hotfix", info2.VersionID)
		}
		calls, err := os.ReadFile(countFile)
		if err != nil {
			t.Fatal(err)
		}
		if len(calls) != 1 {
			t.Fatalf("expected 1 fork (cache hit for binary probe), got %d", len(calls))
		}
	})
}

func TestRunscCommandEnvStripsSidecarDir(t *testing.T) {
	base := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"GVISOR_SIDECAR_BINARIES_DIR=/old/gvisor-bin",
		"HOME=/root",
		"GVISOR_SIDECAR_BINARIES_DIR=/another/dir",
	}
	filtered := runscCommandEnv(base)
	want := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"HOME=/root",
	}
	if len(filtered) != len(want) || filtered[0] != want[0] || filtered[1] != want[1] {
		t.Fatalf("runscCommandEnv = %v, want %v", filtered, want)
	}

	t.Setenv("GVISOR_SIDECAR_BINARIES_DIR", "/stale/sidecars")
	t.Setenv("RUNSC_ENV_NIL_KEEP", "ok")
	fromNil := runscCommandEnv(nil)
	var sawKeep bool
	for _, entry := range fromNil {
		if strings.HasPrefix(entry, gvisorSidecarBinariesDirEnvPrefix) {
			t.Fatalf("runscCommandEnv(nil) kept %q", entry)
		}
		if entry == "RUNSC_ENV_NIL_KEEP=ok" {
			sawKeep = true
		}
	}
	if !sawKeep {
		t.Fatalf("runscCommandEnv(nil) did not inherit process environment")
	}
}

func TestProtocolGoldenJSON(t *testing.T) {
	rawSocket, err := os.CreateTemp(t.TempDir(), "raw-socket")
	if err != nil {
		t.Fatal(err)
	}
	defer rawSocket.Close()

	netCfg := NetworkConfig{
		Interface: &net.Interface{
			Index:        1,
			MTU:          1500,
			Name:         "tap.0a580002",
			HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		},
		IP:          net.ParseIP("10.88.0.2"),
		LinkAddress: net.HardwareAddr{0x02, 0xfc, 0x0a, 0x58, 0x00, 0x02},
		Mask:        net.CIDRMask(24, 32),
		Gateway:     net.ParseIP("10.88.0.1"),
	}

	t.Run("StartRoot", func(t *testing.T) {
		cases := []struct {
			profile ProtocolProfile
			want    string
		}{
			{
				profile: ProtocolV1,
				want:    `{"method":"containerManager.StartRoot","arg":"sandbox-123"}`,
			},
			{
				profile: ProtocolV2,
				want:    `{"method":"containerManager.StartRoot","arg":{"CID":"sandbox-123"}}`,
			},
			{
				profile: ProtocolV3,
				want:    `{"method":"containerManager.StartRoot","arg":{"CID":"sandbox-123"}}`,
			},
		}
		for _, tc := range cases {
			arg, err := buildStartRootArg(tc.profile, "sandbox-123")
			if err != nil {
				t.Fatalf("profile %s: %v", tc.profile, err)
			}
			got, err := json.Marshal(&clientCall{Method: contMgrRootContainerStart, Arg: arg})
			if err != nil {
				t.Fatalf("marshal profile %s: %v", tc.profile, err)
			}
			if string(got) != tc.want {
				t.Fatalf("StartRoot(%s) JSON:\n got: %s\nwant: %s", tc.profile, got, tc.want)
			}
		}
	})

	t.Run("SetNetworkArgs_V1_V2", func(t *testing.T) {
		const wantV1 = `{"method":"containerManager.SetNetworkArgs","arg":{"LoopbackLinks":[{"Name":"lo","Addresses":[{"Address":"127.0.0.1","PrefixLen":8},{"Address":"::1","PrefixLen":128}],"Routes":null,"GVisorGRO":false}],"FDBasedLinks":[{"Name":"eth0","InterfaceIndex":0,"MTU":1500,"Addresses":[{"Address":"10.88.0.2","PrefixLen":24}],"Routes":[{"Destination":{"IP":"10.88.0.0","Mask":"////AA=="},"Gateway":"","MTU":0}],"GSOMaxSize":0,"GVisorGSOEnabled":false,"GVisorGRO":false,"TXChecksumOffload":false,"RXChecksumOffload":false,"LinkAddress":"AvwKWAAC","QDisc":1,"TBFRate":0,"TBFBurst":0,"Neighbors":null,"NumChannels":1,"ProcessorsPerChannel":0}],"Defaultv4Gateway":{"Route":{"Destination":{"IP":"0.0.0.0","Mask":"AAAAAA=="},"Gateway":"10.88.0.1","MTU":0},"Name":"eth0"},"Defaultv6Gateway":{"Route":{"Destination":{"IP":"","Mask":null},"Gateway":"","MTU":0},"Name":""},"PCAP":false,"LogPackets":false,"NATBlob":false,"PauseExternalNetworking":false,"AllowConnectedOnSave":false}}`
		for _, profile := range []ProtocolProfile{ProtocolV1, ProtocolV2} {
			arg, err := buildNetworkArgsForProfile(profile, netCfg, rawSocket)
			if err != nil {
				t.Fatalf("profile %s: %v", profile, err)
			}
			got, err := json.Marshal(&clientCall{Method: contMgrSetNetworkArgs, Arg: arg})
			if err != nil {
				t.Fatalf("marshal profile %s: %v", profile, err)
			}
			if string(got) != wantV1 {
				t.Fatalf("SetNetworkArgs(%s) JSON:\n got: %s\nwant: %s", profile, got, wantV1)
			}
		}
	})

	t.Run("SetNetworkArgs_V3", func(t *testing.T) {
		const wantV3 = `{"method":"containerManager.SetNetworkArgs","arg":{"LoopbackLinks":[{"Name":"lo","Addresses":["127.0.0.1/8","::1/128"],"Routes":null,"GVisorGRO":false}],"FDBasedLinks":[{"Name":"eth0","InterfaceIndex":0,"MTU":1500,"Addresses":["10.88.0.2/24"],"Routes":[{"Destination":"10.88.0.0/24","Gateway":"","MTU":0}],"GSOMaxSize":0,"GVisorGSOEnabled":false,"GVisorGRO":false,"TXChecksumOffload":false,"RXChecksumOffload":false,"LinkAddress":"AvwKWAAC","QDisc":1,"TBFRate":0,"TBFBurst":0,"Neighbors":null,"NumChannels":1,"ProcessorsPerChannel":0}],"Defaultv4Gateway":{"Route":{"Destination":"0.0.0.0/0","Gateway":"10.88.0.1","MTU":0},"Name":"eth0"},"Defaultv6Gateway":{"Route":{"Destination":"","Gateway":"","MTU":0},"Name":""},"PCAP":false,"LogPackets":false,"NATBlob":false,"PauseExternalNetworking":false,"AllowConnectedOnSave":false}}`
		arg, err := buildNetworkArgsForProfile(ProtocolV3, netCfg, rawSocket)
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(&clientCall{Method: contMgrSetNetworkArgs, Arg: arg})
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != wantV3 {
			t.Fatalf("SetNetworkArgs(v3) JSON:\n got: %s\nwant: %s", got, wantV3)
		}
	})

	t.Run("RestoreOpts", func(t *testing.T) {
		const wantRestore = `{"method":"containerManager.Restore","arg":{"HavePagesFile":true,"HaveDeviceFile":false,"Background":true,"use_checkpoint_gofer":false}}`
		opts := &restoreOpts{
			payload:       filePayload{Files: []*os.File{rawSocket}},
			HavePagesFile: true,
			Background:    true,
		}
		got, err := json.Marshal(&clientCall{Method: contMgrRestore, Arg: opts})
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != wantRestore {
			t.Fatalf("RestoreOpts JSON:\n got: %s\nwant: %s", got, wantRestore)
		}
	})
}
