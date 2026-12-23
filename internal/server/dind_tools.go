// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/inclusionAI/sandboxd/internal/util"
)

// The node packages an immutable bundle for each architecture. A live
// snapshotter may fault executable pages back in after restore, so a path or
// source revision alone cannot identify compatible files.
func verifyDinDTools(dir, stateRoot string) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return "", fmt.Errorf("invalid DinD tools directory")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("DinD tools directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("invalid DinD tools directory")
	}
	tools, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolve DinD tools directory: %w", err)
	}
	state, err := util.CanonicalProspectivePath(stateRoot)
	if err != nil {
		return "", fmt.Errorf("resolve managed runtime root: %w", err)
	}
	if mountDestinationsOwn([]string{tools}, state) || mountDestinationsOwn([]string{state}, tools) {
		return "", fmt.Errorf("DinD tools directory must not overlap the managed runtime root")
	}

	// Reconstruct the fixed manifest from the files that will be mounted.
	// Never use paths supplied by the manifest itself.
	var sums strings.Builder
	for _, name := range []string{"akernel-image-bridge", "start-docker", "containerd.toml", "daemon.json"} {
		path := filepath.Join(tools, name)
		info, err := os.Lstat(path)
		if err != nil {
			return "", fmt.Errorf("inspect DinD tool: %w", err)
		}
		executable := name == "akernel-image-bridge" || name == "start-docker"
		if !info.Mode().IsRegular() || (executable && info.Mode().Perm()&0111 == 0) {
			return "", fmt.Errorf("invalid DinD tool %q", name)
		}
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		hash := sha256.New()
		_, err = io.Copy(hash, f)
		f.Close()
		if err != nil {
			return "", fmt.Errorf("hash DinD tool %q: %w", name, err)
		}
		fmt.Fprintf(&sums, "%x  %s\n", hash.Sum(nil), name)
	}
	path := filepath.Join(tools, "SHA256SUMS")
	info, err = os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect DinD tools manifest: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() != int64(sums.Len()) {
		return "", fmt.Errorf("invalid DinD tools manifest")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if string(data) != sums.String() {
		return "", fmt.Errorf("DinD tools do not match SHA256SUMS")
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}
