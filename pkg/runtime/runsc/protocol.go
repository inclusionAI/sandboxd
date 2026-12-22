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
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
)

// ProtocolProfile selects the gVisor control uRPC wire format used by Client.
type ProtocolProfile string

const (
	// ProtocolAuto detects the uRPC wire format from `runsc --version`.
	ProtocolAuto ProtocolProfile = ""
	// ProtocolV1 targets gVisor <= release-20261207.x (StartRoot *string,
	// SetNetworkArgs with net.IP/net.IPNet/ipWithPrefix).
	ProtocolV1 ProtocolProfile = "v1"
	// ProtocolV2 targets gVisor release-20261208.x .. release-20261220.x
	// (StartRoot *StartRootArgs, SetNetworkArgs v1).
	ProtocolV2 ProtocolProfile = "v2"
	// ProtocolV3 targets gVisor >= release-20261221.x (StartRoot *StartRootArgs,
	// SetNetworkArgs with netip.Prefix/netip.Addr).
	ProtocolV3 ProtocolProfile = "v3"

	runscProtocolEnv                  = "SANDBOXD_RUNSC_PROTOCOL"
	gvisorSidecarBinariesDirEnvPrefix = "GVISOR_SIDECAR_BINARIES_DIR="
)

var (
	protocolProbeTimeout    = 3 * time.Second
	runscReleaseDatePattern = regexp.MustCompile(`release-(\d{8})\.(\d+)`)
	protocolCache           sync.Map // protocolCacheKey -> runscBinaryInfo
)

// protocolCacheKey identifies the resolved runsc binary on disk. Wrapper
// scripts that delegate to a mutable target binary do not change their own
// stat metadata; such setups should set SANDBOXD_RUNSC_PROTOCOL or restart
// sandboxd when the underlying binary changes.
type protocolCacheKey struct {
	realpath string
	size     int64
	mtime    int64
	dev      uint64
	ino      uint64
	ctime    int64
}

type runscBinaryInfo struct {
	BinaryPath string
	Version    string
	Profile    ProtocolProfile
}

// runscCommandEnv returns a copy of base with GVISOR_SIDECAR_BINARIES_DIR
// removed so runsc resolves sidecars from its adjacent gvisor-bin/ directory
// instead of tripping sidecar release enforcement on a stale host setting.
func runscCommandEnv(base []string) []string {
	if base == nil {
		base = os.Environ()
	}
	env := make([]string, 0, len(base))
	for _, entry := range base {
		if strings.HasPrefix(entry, gvisorSidecarBinariesDirEnvPrefix) {
			continue
		}
		env = append(env, entry)
	}
	return env
}

func parseProtocolOverride(raw string) (ProtocolProfile, bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return ProtocolAuto, false, nil
	case string(ProtocolV1):
		return ProtocolV1, true, nil
	case string(ProtocolV2):
		return ProtocolV2, true, nil
	case string(ProtocolV3):
		return ProtocolV3, true, nil
	default:
		return "", false, fmt.Errorf("invalid runsc protocol profile %q: expected auto, v1, v2, or v3", raw)
	}
}

func resolveProtocolOverride(override ProtocolProfile) (ProtocolProfile, bool, error) {
	profile, explicit, err := parseProtocolOverride(string(override))
	if err != nil || explicit {
		return profile, explicit, err
	}
	return parseProtocolOverride(os.Getenv(runscProtocolEnv))
}

func detectProtocolInfo(ctx context.Context, binary string, override ProtocolProfile) (runscBinaryInfo, error) {
	profile, explicit, err := resolveProtocolOverride(override)
	if err != nil {
		return runscBinaryInfo{}, err
	}
	if explicit {
		return runscBinaryInfo{
			BinaryPath: binary,
			Profile:    profile,
		}, nil
	}
	return probeRunscBinary(ctx, binary)
}

func resolveRunscBinary(binary string) (string, protocolCacheKey, error) {
	if binary == "" {
		return "", protocolCacheKey{}, fmt.Errorf("runsc binary path is empty")
	}
	resolved := binary
	if !strings.ContainsRune(binary, filepath.Separator) {
		lookedUp, err := exec.LookPath(binary)
		if err != nil {
			return "", protocolCacheKey{}, fmt.Errorf("locate runsc binary %q: %w", binary, err)
		}
		resolved = lookedUp
	}
	realpath, err := filepath.EvalSymlinks(resolved)
	if err != nil {
		return "", protocolCacheKey{}, fmt.Errorf("resolve runsc binary %q: %w", resolved, err)
	}
	realpath, err = filepath.Abs(realpath)
	if err != nil {
		return "", protocolCacheKey{}, fmt.Errorf("resolve absolute runsc binary %q: %w", realpath, err)
	}
	stat, err := os.Stat(realpath)
	if err != nil {
		return "", protocolCacheKey{}, fmt.Errorf("stat runsc binary %q: %w", realpath, err)
	}
	key := protocolCacheKey{
		realpath: realpath,
		size:     stat.Size(),
		mtime:    stat.ModTime().UnixNano(),
	}
	if st, ok := stat.Sys().(*syscall.Stat_t); ok && st != nil {
		key.dev = uint64(st.Dev)
		key.ino = st.Ino
		key.ctime = st.Ctim.Nano()
	}
	return realpath, key, nil
}

func cachedRunscBinaryInfo(binary string) (runscBinaryInfo, bool) {
	_, key, err := resolveRunscBinary(binary)
	if err != nil {
		return runscBinaryInfo{}, false
	}
	cached, ok := protocolCache.Load(key)
	if !ok {
		return runscBinaryInfo{}, false
	}
	return cached.(runscBinaryInfo), true
}

func probeRunscBinary(ctx context.Context, binary string) (runscBinaryInfo, error) {
	realpath, key, err := resolveRunscBinary(binary)
	if err != nil {
		return runscBinaryInfo{}, err
	}
	if cached, ok := protocolCache.Load(key); ok {
		return cached.(runscBinaryInfo), nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, protocolProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, realpath, "--version")
	cmd.Env = runscCommandEnv(os.Environ())
	cmd.WaitDelay = time.Second
	output, err := cmd.Output()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return runscBinaryInfo{}, ctxErr
		}
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			return runscBinaryInfo{}, fmt.Errorf("probe runsc version %s timed out after %s: %w", realpath, protocolProbeTimeout, probeCtx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if detail := outputSnippet(exitErr.Stderr); detail != "" {
				return runscBinaryInfo{}, fmt.Errorf("probe runsc version %s: %w: %s", realpath, err, detail)
			}
		}
		return runscBinaryInfo{}, fmt.Errorf("probe runsc version %s: %w", realpath, err)
	}

	version, profile, matched := parseRunscVersionOutput(string(output))
	if !matched {
		logrus.WithFields(logrus.Fields{
			"runsc_binary":     realpath,
			"runsc_version":    version,
			"protocol_profile": profile,
		}).Warn("unable to parse gVisor release date from runsc --version; defaulting to latest protocol profile (set SANDBOXD_RUNSC_PROTOCOL=v1|v2|v3 to override)")
	}

	info := runscBinaryInfo{
		BinaryPath: realpath,
		Version:    version,
		Profile:    profile,
	}
	protocolCache.Store(key, info)
	return info, nil
}

func parseRunscVersionOutput(output string) (version string, profile ProtocolProfile, matched bool) {
	var firstNonEmpty string
	var versionLine string
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if firstNonEmpty == "" {
			firstNonEmpty = trimmed
		}
		if strings.HasPrefix(trimmed, "runsc version ") {
			versionLine = trimmed
			break
		}
	}
	if versionLine == "" {
		versionLine = firstNonEmpty
	}
	version = versionLine
	if rest, ok := strings.CutPrefix(versionLine, "runsc version "); ok {
		version = strings.TrimSpace(rest)
	}

	match := runscReleaseDatePattern.FindStringSubmatch(versionLine)
	if match == nil {
		return version, ProtocolV3, false
	}
	date, err := strconv.Atoi(match[1])
	if err != nil {
		return version, ProtocolV3, false
	}
	switch {
	case date <= 20261207:
		return version, ProtocolV1, true
	case date <= 20261220:
		return version, ProtocolV2, true
	default:
		return version, ProtocolV3, true
	}
}
