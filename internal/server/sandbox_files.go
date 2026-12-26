// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageconfig"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	sandboxHostnameLimit      = 64
	imageProcessConfigVersion = 1
	imageProcessConfigFile    = "image-process.json"
)

var defaultSandboxFileDestinations = []string{
	"/etc/hosts",
	"/etc/hostname",
	"/etc/resolv.conf",
}

type preparedSandboxFiles struct {
	root         string
	mounts       []*runtime.Mount
	initialFiles []svc.InitialFile
	managedHosts *svc.ManagedHostsState
}

type sandboxHostsPolicy struct {
	dind          bool
	runtime       string
	rootReadonly  bool
	checkpointDir string
	filesystem    bool
}

func (h *sandboxService) validateRestoreTarget(runtimeName, id, checkpointDir string, filesystem bool) error {
	if checkpointDir == "" || (!filesystem && runtimeName != config.RuntimeNameRunsc) {
		return nil
	}
	target, err := util.JoinWithinRoot(h.config.RootDir, "containers", id)
	if err != nil {
		return err
	}
	return util.ValidateRestoreDirectorySeparation(checkpointDir, target)
}

type imageProcessSpec struct {
	Version int      `json:"version"`
	Args    []string `json:"args"`
	Cwd     string   `json:"cwd"`
	User    string   `json:"user"`
}

func buildImageProcessSpec(config *imageconfig.Process) (*imageProcessSpec, error) {
	if config == nil {
		return nil, fmt.Errorf("image process config is unavailable")
	}
	args := make([]string, 0, len(config.Entrypoint)+len(config.Cmd))
	if len(config.Entrypoint) > 0 {
		args = append(args, config.Entrypoint...)
		args = append(args, config.Cmd...)
	} else {
		args = append(args, config.Cmd...)
	}
	if len(args) > 0 && args[0] == "" {
		return nil, fmt.Errorf("image process argv[0] is empty")
	}
	for _, arg := range args {
		if strings.IndexByte(arg, 0) >= 0 {
			return nil, fmt.Errorf("image process argument contains NUL")
		}
	}
	cwd := config.Cwd
	if cwd == "" {
		cwd = "/"
	}
	if !path.IsAbs(cwd) || strings.IndexByte(cwd, 0) >= 0 {
		return nil, fmt.Errorf("image working directory %q is invalid", cwd)
	}
	if strings.IndexByte(config.User, 0) >= 0 {
		return nil, fmt.Errorf("image user contains NUL")
	}
	return &imageProcessSpec{
		Version: imageProcessConfigVersion,
		Args:    args,
		Cwd:     cwd,
		User:    config.User,
	}, nil
}

func (p *preparedSandboxFiles) Mounts() []*runtime.Mount {
	if p == nil {
		return nil
	}
	return p.mounts
}

func (p *preparedSandboxFiles) InitialFiles() []svc.InitialFile {
	if p == nil {
		return nil
	}
	return p.initialFiles
}

func (p *preparedSandboxFiles) ManagedHosts() *svc.ManagedHostsState {
	if p == nil {
		return nil
	}
	return p.managedHosts
}

func selectManagedHostsState(policy sandboxHostsPolicy, ownsHosts bool) (*svc.ManagedHostsState, error) {
	if policy.runtime != config.RuntimeNameRunsc {
		return nil, nil
	}
	if policy.checkpointDir != "" {
		state, err := svc.ReadManagedHostsState(policy.checkpointDir)
		if err != nil {
			return nil, err
		}
		if state == nil {
			if policy.filesystem {
				return nil, status.Error(codes.DataLoss, "filesystem checkpoint lacks managed hosts metadata")
			}
			return nil, nil
		}
		if policy.filesystem && state.Layout == svc.HostsLayoutPrivateRootfs {
			return nil, status.Error(codes.DataLoss, "filesystem checkpoint contains an unmaterialized hosts layout")
		}
		if err := svc.ValidateManagedHostsCompatibility(state, policy.runtime, policy.rootReadonly, ownsHosts); err != nil {
			return nil, err
		}
		return state, nil
	}
	layout := svc.HostsLayoutPrivateRootfs
	if ownsHosts {
		layout = svc.HostsLayoutExternal
	} else if policy.rootReadonly {
		layout = svc.HostsLayoutLegacy
	}
	return &svc.ManagedHostsState{
		Version: svc.ManagedHostsVersion, Layout: layout,
		Runtime: policy.runtime, RootReadonly: policy.rootReadonly,
	}, nil
}

func (p *preparedSandboxFiles) Rollback() {
	if p == nil || p.root == "" {
		return
	}
	_ = os.RemoveAll(p.root)
}

func (h *sandboxService) prepareSandboxFiles(
	sandboxID string,
	defaults svc.SandboxDefaults,
	networkIP net.IP,
	managedDNS bool,
	mounts []*runtime.Mount,
	imageProcess *imageProcessSpec,
	imageProcessTarget string,
	hostsPolicy sandboxHostsPolicy,
) (*preparedSandboxFiles, error) {
	hostname := defaults.Hostname
	if hostname == "" {
		hostname = svc.DefaultSandboxHostname
	}
	if err := validateSandboxHostname(hostname); err != nil {
		return nil, err
	}
	root, err := util.JoinWithinRoot(h.config.RootDir, "containers", sandboxID, "sandbox-files")
	if err != nil {
		return nil, fmt.Errorf("resolve sandbox file directory: %w", err)
	}
	prepared := &preparedSandboxFiles{
		root:   root,
		mounts: append([]*runtime.Mount(nil), mounts...),
	}
	owners := append([]string(nil), defaults.MountDestinations...)
	for _, mount := range mounts {
		owners = append(owners, mount.GetTarget())
	}
	if imageProcess != nil && mountDestinationsOwn(owners, imageProcessTarget) {
		return nil, fmt.Errorf("mount target conflicts with managed image process config at %s", imageProcessTarget)
	}
	needsHosts := !mountDestinationsOwn(owners, "/etc/hosts")
	prepared.managedHosts, err = selectManagedHostsState(hostsPolicy, !needsHosts)
	if err != nil {
		return nil, fmt.Errorf("prepare managed hosts layout: %w", err)
	}
	privateHosts := prepared.managedHosts != nil && prepared.managedHosts.Layout == svc.HostsLayoutPrivateRootfs
	materializedHosts := prepared.managedHosts != nil && prepared.managedHosts.Layout == svc.HostsLayoutMaterializedRootfs
	if materializedHosts || (privateHosts && hostsPolicy.checkpointDir != "") {
		// Saved filesystem state owns existence and content, including deletion.
		needsHosts = false
	}
	needsHostname := !mountDestinationsOwn(owners, "/etc/hostname")
	needsResolver := managedDNS || !mountDestinationsOwn(owners, "/etc/resolv.conf")
	if !needsHosts && !needsHostname && !needsResolver && imageProcess == nil {
		return prepared, nil
	}
	if err := os.RemoveAll(root); err != nil {
		return nil, fmt.Errorf("remove stale sandbox files: %w", err)
	}
	if err := os.MkdirAll(root, 0755); err != nil {
		return nil, fmt.Errorf("create sandbox file directory: %w", err)
	}
	failed := true
	defer func() {
		if failed {
			prepared.Rollback()
		}
	}()
	if needsHosts {
		if networkIP == nil || net.ParseIP(networkIP.String()) == nil {
			return nil, fmt.Errorf("sandbox network IP is required for /etc/hosts")
		}
		content := fmt.Sprintf(
			"127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n%s %s\n",
			networkIP.String(), hostname,
		)
		if hostsPolicy.dind {
			content += h.interfaceMgr.BridgeIp.String() + " sandboxd.akernel.internal\n"
		}
		if privateHosts {
			prepared.initialFiles = []svc.InitialFile{{Path: "/etc/hosts", Content: []byte(content), Mode: 0644}}
		} else {
			source := filepath.Join(root, "hosts")
			if err := atomicWriteSandboxFile(source, []byte(content)); err != nil {
				return nil, fmt.Errorf("write sandbox hosts: %w", err)
			}
			prepared.mounts = append(prepared.mounts, sandboxFileMount("/etc/hosts", source))
		}
	}
	if needsHostname {
		source := filepath.Join(root, "hostname")
		if err := atomicWriteSandboxFile(source, []byte(hostname+"\n")); err != nil {
			return nil, fmt.Errorf("write sandbox hostname: %w", err)
		}
		prepared.mounts = append(prepared.mounts, sandboxFileMount("/etc/hostname", source))
	}
	if needsResolver {
		resolver := h.resolverSource(managedDNS)
		info, err := os.Stat(resolver)
		if err != nil {
			return nil, fmt.Errorf("inspect resolver source %s: %w", resolver, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("resolver source %s is not a regular file", resolver)
		}
		if !managedDNS && (h.aclMgr == nil || hostsPolicy.runtime != config.RuntimeNameRunc) {
			prepared.mounts = append(prepared.mounts, sandboxFileMount("/etc/resolv.conf", resolver))
		} else {
			content, err := h.resolverContent(managedDNS)
			if err != nil {
				return nil, err
			}
			source := filepath.Join(root, "resolv.conf")
			if err := atomicWriteSandboxFile(source, content); err != nil {
				return nil, fmt.Errorf("write sandbox resolver: %w", err)
			}
			prepared.mounts = append(prepared.mounts, sandboxFileMount("/etc/resolv.conf", source))
		}
	}
	if imageProcess != nil {
		content, err := json.Marshal(imageProcess)
		if err != nil {
			return nil, fmt.Errorf("marshal image process config: %w", err)
		}
		source := filepath.Join(root, imageProcessConfigFile)
		if err := atomicWriteSandboxFile(source, content); err != nil {
			return nil, fmt.Errorf("write image process config: %w", err)
		}
		prepared.mounts = append(prepared.mounts, sandboxFileMount(imageProcessTarget, source))
	}
	failed = false
	return prepared, nil
}

func validateManagedResolverMounts(mounts []*runtime.Mount) error {
	for _, mount := range mounts {
		if mount == nil {
			continue
		}
		if mountDestinationsOwn([]string{mount.GetTarget()}, "/etc/resolv.conf") {
			return fmt.Errorf("mount target %q conflicts with managed DNS", mount.GetTarget())
		}
	}
	return nil
}

func validateImageProcessTarget(target string) error {
	if strings.IndexByte(target, 0) >= 0 || !path.IsAbs(target) {
		return fmt.Errorf("inject_entrypoint path %q must be absolute", target)
	}
	if target == "/" || path.Clean(target) != target {
		return fmt.Errorf("inject_entrypoint path %q must be a canonical file path", target)
	}
	return nil
}

func validateImageProcessMounts(mounts []*runtime.Mount, target string) error {
	for _, mount := range mounts {
		if mount == nil {
			continue
		}
		if mountDestinationsOwn([]string{mount.GetTarget()}, target) {
			return fmt.Errorf(
				"mount target %q conflicts with managed image process config at %s",
				mount.GetTarget(),
				target,
			)
		}
	}
	return nil
}

func (h *sandboxService) resolverSource(managed bool) string {
	if !managed && h.config.DirectResolvConfPath != "" {
		return h.config.DirectResolvConfPath
	}
	if h.config.ResolvConfPath != "" {
		return h.config.ResolvConfPath
	}
	return "/etc/resolv.conf"
}

func (h *sandboxService) resolverContent(managed bool) ([]byte, error) {
	if !managed {
		return os.ReadFile(h.resolverSource(false))
	}
	if h.interfaceMgr == nil || h.interfaceMgr.BridgeIp.To4() == nil {
		return nil, fmt.Errorf("sandbox bridge IPv4 address is required for managed DNS")
	}
	return managedResolverContent(h.interfaceMgr.BridgeIp, h.resolverSource(true))
}

// The guest has a read-only bind of this private inode. A rename would
// leave the guest reading the old file. Called under the per-sandbox lock
// or before admission during recovery. Never write a caller-owned resolver.
func (h *sandboxService) syncRuncResolver(id string, managed bool, apply func(restoreDNS func() error) error) error {
	if apply == nil {
		// Recovery already reconciled the kernel policy.
		apply = func(restoreDNS func() error) error {
			if restoreDNS != nil {
				return restoreDNS()
			}
			return nil
		}
	}
	name, err := util.JoinWithinRoot(h.config.RootDir, "containers", id, "sandbox-files", "resolv.conf")
	if err != nil {
		return err
	}
	old, err := os.ReadFile(name)
	if os.IsNotExist(err) {
		if !managed {
			return apply(nil)
		}
		return fmt.Errorf("runc resolver is not managed by sandboxd: %w", errord.ErrFailedPrecondition)
	}
	if err != nil {
		return err
	}
	source := h.resolverSource(managed)
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("resolver source %s is not a regular file", source)
	}
	content, err := h.resolverContent(managed)
	if err != nil {
		return err
	}
	// One write, no truncate. Keep the larger length so a concurrent
	// multi-read cannot resume at the tail of the next version.
	if len(content) < len(old) {
		content = append(content, bytes.Repeat([]byte{'\n'}, len(old)-len(content))...)
	}
	if bytes.Equal(old, content) {
		return apply(nil)
	}
	f, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	rollback := func() error {
		if len(old) < len(content) {
			old = append(old, bytes.Repeat([]byte{'\n'}, len(content)-len(old))...)
		}
		_, err := f.WriteAt(old, 0)
		return err
	}
	write := func() error {
		n, err := f.WriteAt(content, 0)
		if err == nil {
			return nil
		}
		if n > 0 {
			err = errors.Join(err, rollback())
		}
		if !managed {
			return status.Errorf(codes.Internal, "restore direct DNS: %v", err)
		}
		return err
	}
	// Keep the managed resolver until the ACL is removed. Let the manager
	// roll back the policy if the prepared direct resolver cannot be written.
	if !managed {
		return apply(write)
	}
	if err := write(); err != nil {
		return err
	}
	if err := apply(nil); err != nil {
		return errors.Join(err, rollback())
	}
	return nil
}

func managedResolverContent(gateway net.IP, resolverPath string) ([]byte, error) {
	data, err := os.ReadFile(resolverPath)
	if err != nil {
		return nil, fmt.Errorf("read resolver source %s: %w", resolverPath, err)
	}
	lines := []string{"nameserver " + gateway.String()}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "search", "domain", "options":
			lines = append(lines, strings.Join(fields, " "))
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

func validateSandboxHostname(hostname string) error {
	if hostname == "" {
		return fmt.Errorf("sandbox hostname is empty")
	}
	if len(hostname) > sandboxHostnameLimit {
		return fmt.Errorf("sandbox hostname %q exceeds %d bytes", hostname, sandboxHostnameLimit)
	}
	for _, value := range hostname {
		if unicode.IsSpace(value) || unicode.IsControl(value) || value == '/' || value == '\\' {
			return fmt.Errorf("sandbox hostname %q contains an invalid character", hostname)
		}
	}
	return nil
}

func mountDestinationsOwn(destinations []string, target string) bool {
	target = path.Clean(target)
	for _, value := range destinations {
		destination := path.Clean(value)
		if destination == target || destination == "/" ||
			strings.HasPrefix(target, destination+"/") {
			return true
		}
	}
	return false
}

func sandboxFileMount(destination, source string) *runtime.Mount {
	return &runtime.Mount{
		Target:  destination,
		Type:    "bind",
		Options: []string{"bind", "ro"},
		Source:  &runtime.Mount_HostPath{HostPath: source},
	}
}

func atomicWriteSandboxFile(target string, content []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(target), ".sandbox-file-")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(0644); err != nil {
		return err
	}
	if _, err := temporary.Write(content); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, target)
}
