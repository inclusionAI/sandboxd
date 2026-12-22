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
	"encoding/json"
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
	p1, err := detectProtocol(context.Background(), binary, ProtocolAuto)
	if err != nil {
		t.Fatal(err)
	}
	if p1 != ProtocolV1 {
		t.Fatalf("first probe profile = %q, want %q", p1, ProtocolV1)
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
	p2, err := detectProtocol(context.Background(), binary, ProtocolAuto)
	if err != nil {
		t.Fatal(err)
	}
	if p2 != ProtocolV1 {
		t.Fatalf("cached probe profile = %q, want %q", p2, ProtocolV1)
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
	p3, err := detectProtocol(context.Background(), binary, ProtocolAuto)
	if err != nil {
		t.Fatal(err)
	}
	if p3 != ProtocolV3 {
		t.Fatalf("updated probe profile = %q, want %q", p3, ProtocolV3)
	}
	calls, err = os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 forks after mtime change, got %d", len(calls))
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

	profile, err := detectProtocol(context.Background(), binary, ProtocolAuto)
	if err != nil {
		t.Fatal(err)
	}
	if profile != ProtocolV3 {
		t.Fatalf("dev build profile = %q, want %q", profile, ProtocolV3)
	}
	if !strings.Contains(buf.String(), "defaulting to latest protocol profile") {
		t.Fatalf("expected warning log for unparseable version, got %q", buf.String())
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
		got, err := detectProtocol(context.Background(), missingBinary, tc.override)
		if err != nil || got != tc.want {
			t.Fatalf("detectProtocol(override=%q) = (%q, %v), want (%q, nil)", tc.override, got, err, tc.want)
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
		got, err := detectProtocol(context.Background(), missingBinary, ProtocolAuto)
		if err != nil || got != tc.want {
			t.Fatalf("detectProtocol(env=%q) = (%q, %v), want (%q, nil)", tc.env, got, err, tc.want)
		}
	}

	// auto falls through to probing.
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'runsc version release-20261214.0'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(runscProtocolEnv, "AUTO")
	got, err := detectProtocol(context.Background(), binary, "auto")
	if err != nil || got != ProtocolV2 {
		t.Fatalf("detectProtocol(auto) = (%q, %v), want (%q, nil)", got, err, ProtocolV2)
	}

	// Invalid overrides fail explicitly.
	t.Setenv(runscProtocolEnv, "")
	if _, err := detectProtocol(context.Background(), binary, "v99"); err == nil {
		t.Fatal("expected error for invalid option override")
	}
	t.Setenv(runscProtocolEnv, "invalid")
	if _, err := detectProtocol(context.Background(), binary, ProtocolAuto); err == nil {
		t.Fatal("expected error for invalid env override")
	}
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
