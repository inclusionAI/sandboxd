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
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const incrementalModeFlag = "--checkpoint-mode=" + config.CheckpointModeIncremental

const (
	contMgrSetNetworkArgs     = "containerManager.SetNetworkArgs"
	contMgrRootContainerStart = "containerManager.StartRoot"
	contMgrRestore            = "containerManager.Restore"
	contMgrWait               = "containerManager.Wait"
)

type controlRPC interface {
	Call(method string, arg, result any) error
	Close() error
}

type interruptibleControlRPC interface {
	Interrupt() error
}

// Client is sandboxd's narrow adapter over upstream gVisor runsc. It avoids
// linking runsc/boot or runsc/container directly because those packages pull in
// the sentry/boot build graph and generated artifacts.
type Client struct {
	Binary  string
	RootDir string
	Options Options

	// Wait requests submitted during startup, before the monitor owns them.
	startupWaits    sync.Map // sandbox ID -> *rpcClient
	protocolLogOnce sync.Once
}

type Options struct {
	views                *checkpointViews
	AutomaticCheckpoints bool
	LazyDemandOnly       bool
	RestoreMapUnit       uint64

	ExtraArgs          []string
	Platform           string
	FilestoreDir       string
	OverlayTmpfsSize   string
	DebugLogPath       string
	IgnoreCgroups      bool
	PlatformDevicePath string
	CheckpointDirectIO bool
	BackgroundRestore  bool
	ProtocolProfile    ProtocolProfile
}

type StartArgs struct {
	prepared    *automaticImage
	ID          string
	BundleDir   string
	UserStdout  string
	UserStderr  string
	RootOverlay string
	// SeededRootfs makes the bundle-relative managed seed annotation resolvable.
	SeededRootfs       bool
	ObserveRestoreExit bool
	// FilestoreAdoptDir is per-restore state, never a persistent global option.
	FilestoreAdoptDir string
	ManagedFilestores bool
	ReadonlyRootfs    bool
	Network           NetworkConfig
}

func NewClient(binary, rootDir string) *Client {
	return NewClientWithOptions(binary, rootDir, Options{})
}

func NewClientWithOptions(binary, rootDir string, options Options) *Client {
	if options.ExtraArgs == nil {
		options.ExtraArgs = []string{"--net-raw=true"}
	}
	return &Client{
		Binary:  binary,
		RootDir: rootDir,
		Options: options,
	}
}

// Create performs the single required runsc binary exec. It intentionally uses
// regular files for stdio so the boot/gofer processes do not inherit pipes held
// by exec.Cmd, which can otherwise make create appear to hang.
func (c *Client) Create(ctx context.Context, args StartArgs) (retErr error) {
	if args.ID == "" {
		return fmt.Errorf("container id is empty")
	}
	if args.BundleDir == "" {
		return fmt.Errorf("bundle dir is empty for %s", args.ID)
	}
	if c.Options.FilestoreDir == "" {
		return fmt.Errorf("filestore directory is empty for %s", args.ID)
	}
	if err := validateCreateFlags(c.Options.ExtraArgs, c.Options.RestoreMapUnit); err != nil {
		return err
	}
	if args.SeededRootfs {
		var err error
		c, args, err = c.forSeededCreate(args)
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(c.RootDir, 0711); err != nil {
		return fmt.Errorf("create runsc root %s: %w", c.RootDir, err)
	}

	stdin, err := os.Open(os.DevNull)
	if err != nil {
		return fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer stdin.Close()

	stdout, err := openOutputFile(args.UserStdout)
	if err != nil {
		return fmt.Errorf("open stdout file %q: %w", args.UserStdout, err)
	}
	defer stdout.Close()

	stderr, err := openOutputFile(args.UserStderr)
	if err != nil {
		return fmt.Errorf("open stderr file %q: %w", args.UserStderr, err)
	}
	defer stderr.Close()

	cmdArgs := append(c.globalArgs(),
		"-network=sandbox",
	)
	cmdArgs = append(cmdArgs, c.Options.ExtraArgs...)
	if c.Options.LazyDemandOnly {
		cmdArgs = append(cmdArgs, "--restore-page-prefetch=none")
	}
	if unit := c.Options.RestoreMapUnit; unit != 0 {
		cmdArgs = append(cmdArgs, "--restore-map-unit="+strconv.FormatUint(unit, 10))
	}
	// Missing new metadata is only a legacy candidate. Strict validation must
	// still reject its saved upper-tar annotation during Restore.
	cmdArgs = append(cmdArgs, "--restore-spec-validation=enforce")
	if args.SeededRootfs {
		cmdArgs = append(cmdArgs, "--allow-rootfs-tar-annotation=true")
	}
	if c.Options.DebugLogPath != "" {
		cmdArgs = append(cmdArgs, "-debug-log="+c.Options.DebugLogPath)
	}
	rootOverlay := args.RootOverlay
	if rootOverlay == "" {
		rootOverlay = RootFileOverlay(c.Options.FilestoreDir, c.Options.OverlayTmpfsSize)
	}
	cmdArgs = append(cmdArgs, "--overlay2="+rootOverlay)
	if c.Options.AutomaticCheckpoints {
		if args.FilestoreAdoptDir != "" {
			return errors.New("incremental checkpoints cannot adopt full-mode filestores")
		}
		cmdArgs = append(cmdArgs, incrementalModeFlag)
	}
	if c.Options.AutomaticCheckpoints || args.ManagedFilestores || args.FilestoreAdoptDir != "" {
		// Keep local backing files on the launcher's mount to allow
		// range copies between the live layer and the capture workspace.
		cmdArgs = append(cmdArgs, "--filestore-parent-mountns=true")
	}
	if args.FilestoreAdoptDir != "" {
		cmdArgs = append(cmdArgs, "--filestore-adopt-dir="+args.FilestoreAdoptDir)
	}
	cmdArgs = append(cmdArgs, "create")
	cmdArgs = append(cmdArgs,
		"--bundle", args.BundleDir,
		args.ID,
	)
	cmd := exec.CommandContext(ctx, c.Binary, cmdArgs...)
	if args.SeededRootfs {
		if cmd.Err == nil && !filepath.IsAbs(cmd.Path) {
			// exec.Command resolves a bare name via the caller's PATH before
			// chdir. Keep that resolution even with a relative PATH entry.
			cmd.Path, err = absoluteHostPath(cmd.Path)
			if err != nil {
				return err
			}
		}
		cmd.Dir = args.BundleDir
	}
	cmd.Env = runscCommandEnv(os.Environ())
	cmd.WaitDelay = time.Second
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	start := time.Now()
	logrus.Debugf("runsc create command started, id: %s, args: %v", args.ID, cmdArgs)
	if args.ObserveRestoreExit {
		err = createObserved(ctx, cmd, c.stateFilePath(args.ID), args.BundleDir)
	} else {
		err = cmd.Run()
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if stderrOutput := readOutputSnippet(args.UserStderr); stderrOutput != "" {
			return fmt.Errorf("runsc create %s failed: %w: %s", args.ID, err, stderrOutput)
		}
		return fmt.Errorf("runsc create %s failed: %w", args.ID, err)
	}
	logrus.Debugf("runsc create command finished, id: %s, cost: %v", args.ID, time.Since(start))
	return nil
}

// RootFileOverlay returns a writable root overlay backed by dir.
func RootFileOverlay(dir, size string) string {
	overlay := "root:dir=" + dir
	if size == "" {
		return overlay
	}
	return overlay + ",size=" + size
}

func validateCreateFlags(args []string, unit uint64) error {
	if unit != 0 {
		if unit < 4096 || unit > 1<<30 || unit&(unit-1) != 0 {
			return fmt.Errorf("restore_map_unit must be zero or a power of two between 4096 and 1073741824 bytes")
		}
		for _, arg := range args {
			if strings.HasPrefix(arg, "--restore-map-unit=") {
				return fmt.Errorf("restore_map_unit conflicts with --restore-map-unit in extra_args")
			}
		}
	}
	return validateExtraArgs(args)
}

// Extra arguments are flags, not shell text or runsc subcommands. Require
// --name=value even for booleans, so a flag cannot consume a managed argument.
func validateExtraArgs(args []string) error {
	for _, arg := range args {
		name, _, hasValue := strings.Cut(arg, "=")
		if !hasValue || !strings.HasPrefix(name, "--") || len(name) == 2 || strings.ContainsAny(arg, "\x00\r\n") {
			return fmt.Errorf("invalid extra_args entry %q: use --name=value (including booleans)", arg)
		}
		switch name {
		case "--copy-sources", "--checkpoint-mode", "--memory-dirty-tracking", "--filestore-lazy-restore", "--restore-page-prefetch", "--root", "--platform", "--network", "--overlay2", "--ignore-cgroups", "--debug-log", "--bundle", "--filestore-adopt-dir", "--filestore-clone-on-adopt", "--filestore-parent-mountns", "--allow-rootfs-tar-annotation", "--restore-spec-validation":
			return fmt.Errorf("extra_args cannot override sandboxd-managed flag %s", name)
		}
	}
	return nil
}

// forSeededCreate changes only this invocation. Keep the old meaning of every
// host path affected by cmd.Dir; bare executable names still use PATH lookup.
func (c *Client) forSeededCreate(args StartArgs) (*Client, StartArgs, error) {
	normalized := Client{Binary: c.Binary, RootDir: c.RootDir, Options: c.Options}
	normalized.Options.ExtraArgs = append([]string(nil), c.Options.ExtraArgs...)
	paths := []*string{&normalized.RootDir, &normalized.Options.FilestoreDir, &normalized.Options.DebugLogPath, &args.BundleDir, &args.FilestoreAdoptDir}
	if strings.ContainsRune(normalized.Binary, filepath.Separator) {
		paths = append(paths, &normalized.Binary)
	}
	for _, value := range paths {
		if *value == "" {
			continue
		}
		absolute, err := absoluteHostPath(*value)
		if err != nil {
			return nil, args, err
		}
		*value = absolute
	}
	if args.RootOverlay != "" {
		value, err := absoluteOverlayDirectory(args.RootOverlay)
		if err != nil {
			return nil, args, err
		}
		args.RootOverlay = value
	}
	// Path-valued flags in the pinned runsc/config/flags.go. Other flags are
	// booleans, numbers, enums, addresses or container-relative values.
	for i, arg := range normalized.Options.ExtraArgs {
		key, value, _ := strings.Cut(arg, "=")
		absolute, err := absoluteRunscPathFlag(key, value)
		if err != nil {
			return nil, args, err
		}
		normalized.Options.ExtraArgs[i] = key + "=" + absolute
	}
	return &normalized, args, nil
}

func absoluteRunscPathFlag(key, value string) (string, error) {
	switch key {
	case "--checkpoint-pin-dir", "--log", "--debug-log", "--panic-log", "--coverage-report", "--pcap-log", "--final-metrics-log", "--profiling-metrics-log", "--profile-block", "--profile-cpu", "--profile-heap", "--profile-mutex", "--trace", "--pod-init-config", "--shared-root", "--TESTONLY-autosave-image-path", "--boot-times-log", "--passt-binary", "--network-proxy-path":
		if value != "" && !(key == "--profiling-metrics-log" && value == "-") {
			return absoluteHostPath(value)
		}
	case "--platform_device_path":
		return absolutePlatformDevicePaths(value)
	case "--overlay2":
		return absoluteOverlayDirectory(value)
	}
	return value, nil
}

// Match the pinned runsc parser: without '=' the whole value is one path;
// otherwise only paths in comma-separated platform=path pairs change with CWD.
func absolutePlatformDevicePaths(value string) (string, error) {
	if !strings.Contains(value, "=") {
		if value == "" {
			return value, nil
		}
		return absoluteHostPath(value)
	}
	pairs := strings.Split(value, ",")
	seen := make(map[string]struct{}, len(pairs))
	for i, pair := range pairs {
		name, path, ok := strings.Cut(pair, "=")
		if !ok || name == "" || path == "" {
			return "", fmt.Errorf("invalid --platform_device_path %q: expected platform=path pairs with non-empty names and paths", value)
		}
		if _, duplicate := seen[name]; duplicate {
			return "", fmt.Errorf("invalid --platform_device_path %q: duplicate platform %q", value, name)
		}
		seen[name] = struct{}{}
		absolute, err := absoluteHostPath(path)
		if err != nil {
			return "", err
		}
		pairs[i] = name + "=" + absolute
	}
	return strings.Join(pairs, ","), nil
}

func absoluteHostPath(value string) (string, error) {
	if filepath.IsAbs(value) {
		return value, nil
	}
	cwd, err := os.Getwd()
	if err != nil || value == "" {
		return cwd, err
	}
	// Do not Clean: the kernel must resolve symlinks before a following '..'.
	// Keep trailing separators too; runsc uses them to identify log directories.
	return strings.TrimSuffix(cwd, string(filepath.Separator)) + string(filepath.Separator) + value, nil
}

func absoluteOverlayDirectory(value string) (string, error) {
	prefix := ""
	if strings.HasPrefix(value, "root:") || strings.HasPrefix(value, "all:") {
		scope, rest, _ := strings.Cut(value, ":")
		prefix, value = scope+":", rest
	}
	if !strings.HasPrefix(value, "dir=") {
		return prefix + value, nil
	}
	directory, options, hasOptions := strings.Cut(strings.TrimPrefix(value, "dir="), ",")
	if directory == "" {
		return "", errors.New("root overlay directory is empty")
	}
	absolute, err := absoluteHostPath(directory)
	if err != nil {
		return "", err
	}
	result := prefix + "dir=" + absolute
	if hasOptions {
		result += "," + options
	}
	return result, nil
}

func (c *Client) globalArgs() []string {
	args := []string{"--root", c.RootDir}
	if c.Options.Platform != "" {
		args = append(args, "--platform="+c.Options.Platform)
	}
	if c.Options.IgnoreCgroups {
		args = append(args, "--ignore-cgroups")
	}
	return args
}

func openOutputFile(path string) (*os.File, error) {
	if path == "" {
		return os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
}

func readOutputSnippet(path string) string {
	if path == "" || path == os.DevNull {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return outputSnippet(data)
}

func outputSnippet(data []byte) string {
	const maxSnippetLen = 4096
	if len(data) > maxSnippetLen {
		data = data[len(data)-maxSnippetLen:]
	}
	return strings.TrimSpace(strings.ToValidUTF8(string(data), "?"))
}

type startRootArgs struct {
	payload filePayload `json:"-"`

	CID string `json:"CID"`
}

func (a *startRootArgs) filePayload() []*os.File {
	return a.payload.Files
}

func (a *startRootArgs) setFilePayload(files []*os.File) {
	a.payload.Files = files
}

func buildStartRootArg(profile ProtocolProfile, cid string) (any, error) {
	switch profile {
	case ProtocolV1:
		return &cid, nil
	case ProtocolV2, ProtocolV3:
		return &startRootArgs{CID: cid}, nil
	default:
		return nil, fmt.Errorf("unsupported runsc protocol profile %q", profile)
	}
}

func (c *Client) logProtocolInfo(info runscBinaryInfo) {
	c.protocolLogOnce.Do(func() {
		fields := logrus.Fields{
			"runsc_binary":     info.BinaryPath,
			"runsc_version":    info.Version,
			"protocol_profile": info.Profile,
		}
		if info.VersionID != "" {
			fields["version_id"] = info.VersionID
		}
		if info.RunscSHA256 != "" {
			fields["runsc_sha256"] = info.RunscSHA256
		}
		logrus.WithFields(fields).Info("detected runsc protocol profile")
	})
}

// LogProtocolInfo performs a best-effort startup probe so the daemon logs the
// detected runsc binary, version, and protocol profile early.
func (c *Client) LogProtocolInfo(ctx context.Context) {
	info, err := c.RuntimeProtocolInfo(ctx)
	if err != nil {
		logrus.WithError(err).WithField("runsc_binary", c.Binary).Debug("skip eager runsc protocol probe")
		return
	}
	c.logProtocolInfo(info)
}

func (c *Client) resolveProtocol(ctx context.Context) (ProtocolProfile, error) {
	info, err := detectProtocolInfo(ctx, c.Binary, c.Options.ProtocolProfile)
	if err != nil {
		return "", err
	}
	c.logProtocolInfo(info)
	return info.Profile, nil
}

// RuntimeProtocolInfo returns the effective protocol profile together with the
// resolved runsc binary identity (version string, SHA-256 digest, and optional
// adjacent .gvisor-version / .gvisor-archive-sha512 metadata). Even when an
// explicit protocol override is configured, it queries/populates the identity
// cache while preserving the overridden profile and degrading gracefully if
// `runsc --version` fails or times out.
func (c *Client) RuntimeProtocolInfo(ctx context.Context) (runscBinaryInfo, error) {
	profile, explicit, err := resolveProtocolOverride(c.Options.ProtocolProfile)
	if err != nil {
		return runscBinaryInfo{}, err
	}
	if explicit {
		info := runscBinaryInfo{
			BinaryPath: c.Binary,
			Profile:    profile,
		}
		realpath, key, resolveErr := resolveRunscBinary(c.Binary)
		if resolveErr != nil {
			logrus.WithError(resolveErr).WithFields(logrus.Fields{
				"runsc_binary":     c.Binary,
				"protocol_profile": profile,
			}).Warn("resolve runsc binary for identity metadata under protocol override")
			c.logProtocolInfo(info)
			return info, nil
		}
		info.BinaryPath = realpath
		probed, probeErr := probeRunscBinaryResolved(ctx, realpath, key, false)
		if probeErr != nil {
			logrus.WithError(probeErr).WithFields(logrus.Fields{
				"runsc_binary":     realpath,
				"protocol_profile": profile,
			}).Warn("probe runsc version under protocol override; preserving override profile and binary identity")
			sha256Hex, hashErr := cachedFileSHA256(realpath, key)
			if hashErr != nil {
				logrus.WithError(hashErr).WithField("runsc_binary", realpath).Warn("compute runsc sha256")
			} else {
				info.RunscSHA256 = sha256Hex
			}
		} else {
			info.Version = probed.Version
			info.RunscSHA256 = probed.RunscSHA256
		}
		info.VersionID, info.ArchiveSHA512 = readAdjacentGVisorIdentity(realpath)
		c.logProtocolInfo(info)
		return info, nil
	}

	info, err := probeRunscBinary(ctx, c.Binary)
	if err != nil {
		return runscBinaryInfo{}, err
	}
	info.VersionID, info.ArchiveSHA512 = readAdjacentGVisorIdentity(info.BinaryPath)
	c.logProtocolInfo(info)
	return info, nil
}

// Start configures external networking with a cached TAP FD and starts the root
// container through gVisor's existing control RPCs.
func (c *Client) Start(ctx context.Context, args StartArgs) error {
	logrus.Debugf("runsc start rpc flow started, id: %s", args.ID)
	profile, err := c.resolveProtocol(ctx)
	if err != nil {
		return fmt.Errorf("detect runsc protocol for %s: %w", args.ID, err)
	}
	state, err := c.loadState(args.ID)
	if err != nil {
		return fmt.Errorf("load runsc state for %s: %w", args.ID, err)
	}
	logrus.Debugf("runsc start loaded state, id: %s, control_socket: %s", args.ID, state.Sandbox.ControlSocketPath)

	logrus.Debugf("runsc start opening TAP, id: %s, interface: %+v", args.ID, args.Network.Interface)
	tap, err := OpenTAP(*args.Network.Interface)
	if err != nil {
		return err
	}
	defer tap.Close()
	logrus.Debugf("runsc start opened TAP, id: %s", args.ID)

	networkArgs, err := buildNetworkArgsForProfile(profile, args.Network, tap)
	if err != nil {
		return err
	}
	startRootArg, err := buildStartRootArg(profile, args.ID)
	if err != nil {
		return err
	}
	logrus.Debugf("runsc start built network args, id: %s, profile: %s", args.ID, profile)

	logrus.Debugf("runsc start connecting control socket, id: %s, socket: %s", args.ID, state.Sandbox.ControlSocketPath)
	conn, err := connectRPC(state.Sandbox.ControlSocketPath)
	if err != nil {
		return fmt.Errorf("connect runsc control socket for %s: %w", args.ID, err)
	}
	logrus.Debugf("runsc start connected control socket, id: %s", args.ID)

	if err := callContextWithTimeout(ctx, conn, contMgrSetNetworkArgs, networkArgs, nil, 30*time.Second); err != nil {
		conn.Close()
		return fmt.Errorf("set network arguments for %s: %w", args.ID, err)
	}
	if err := callContextWithTimeout(ctx, conn, contMgrRootContainerStart, startRootArg, nil, 30*time.Second); err != nil {
		conn.Close()
		return fmt.Errorf("start root container %s: %w", args.ID, err)
	}
	return c.finishStart(args.ID, conn)
}

// Checkpoint saves a sandbox to imageDir using the stable upstream runsc CLI.
func (c *Client) Checkpoint(
	ctx context.Context, id, imageDir string, compress, leaveRunning bool,
) error {
	if id == "" {
		return fmt.Errorf("container id is empty")
	}
	if imageDir == "" {
		return fmt.Errorf("checkpoint image directory is empty for %s", id)
	}

	args := append(c.globalArgs(), "checkpoint")
	if compress {
		args = append(args, "--compression=flate-best-speed")
	} else {
		args = append(args, "--compression=none")
		if c.Options.CheckpointDirectIO {
			args = append(args, "--direct")
		}
	}
	if leaveRunning {
		args = append(args, "--leave-running")
	}
	sidecar, err := c.useFilestoreSidecar(id)
	if err != nil {
		return err
	}
	if sidecar {
		args = append(args,
			"--skip-filestore-pages",
			"--filestore-snapshot-dir="+filepath.Join(imageDir, filestoreDirectoryName),
		)
	}
	if c.Options.views != nil {
		return c.publishRetained(ctx, id, imageDir, leaveRunning, args)
	}
	args = append(args, "--image-path", imageDir, id)
	if err := c.runCheckpoint(ctx, id, args, nil); err != nil {
		// Atomic publication can precede CLI failure. Once runsc clears
		// its stop intent there may be no other copy to retry from.
		if c.Options.AutomaticCheckpoints && !leaveRunning {
			if _, statErr := os.Lstat(filepath.Join(imageDir, "runsc")); !errors.Is(statErr, os.ErrNotExist) {
				return errors.Join(runtimecore.ErrCheckpointOutputUncertain, err, statErr)
			}
		}
		return err
	}
	if sidecar {
		directory, err := filestoreRestoreDirectory(imageDir)
		if err != nil {
			return fmt.Errorf("validate runsc filestore checkpoint: %w", err)
		}
		if directory == "" {
			return fmt.Errorf("runsc checkpoint did not produce a filestore manifest")
		}
	}
	return nil
}

// runCheckpoint distinguishes the exit of runsc from draining its output.
// A descendant can hold a pipe open after a successful publication. In that
// case the caller must still validate and commit the published generation.
func (c *Client) runCheckpoint(ctx context.Context, id string, args []string, files []*os.File) error {
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.Env = runscCommandEnv(os.Environ())
	cmd.ExtraFiles = files
	cmd.WaitDelay = time.Second
	output, err := cmd.CombinedOutput()
	if err == nil || (errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success()) {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return fmt.Errorf("runsc checkpoint %s failed: %w: %s", id, err, strings.TrimSpace(string(output)))
}

type restoreOpts struct {
	AutoHead bool `json:"AutoHead,omitempty"`

	payload filePayload `json:"-"`

	HavePagesFile      bool
	HaveDeviceFile     bool
	Background         bool
	UseCheckpointGofer bool `json:"use_checkpoint_gofer"`
}

const (
	checkpointPagesMetadataName = "pages_meta.img"
	checkpointPagesName         = "pages.img"
)

func (o *restoreOpts) filePayload() []*os.File {
	return o.payload.Files
}

func (o *restoreOpts) setFilePayload(files []*os.File) {
	o.payload.Files = files
}

// Restore connects a runsc sandbox previously created with Create, installs
// its target networking, and restores the checkpoint files.
// The Restore RPC has no fixed timeout because loading a large image may take
// arbitrarily long; it remains cancellable through ctx.
func (c *Client) Restore(ctx context.Context, args StartArgs, imagePath string) error {
	if args.ID == "" {
		return fmt.Errorf("container id is empty")
	}
	if imagePath == "" {
		return fmt.Errorf("checkpoint image path is empty for %s", args.ID)
	}
	if args.Network.Interface == nil {
		return fmt.Errorf("network interface is nil for %s", args.ID)
	}

	profile, err := c.resolveProtocol(ctx)
	if err != nil {
		return fmt.Errorf("detect runsc protocol for %s: %w", args.ID, err)
	}
	state, err := c.loadState(args.ID)
	if err != nil {
		return fmt.Errorf("load runsc state for %s: %w", args.ID, err)
	}
	tap, err := OpenTAP(*args.Network.Interface)
	if err != nil {
		return err
	}
	defer tap.Close()

	networkArgs, err := buildNetworkArgsForProfile(profile, args.Network, tap)
	if err != nil {
		return err
	}
	conn, err := connectRPC(state.Sandbox.ControlSocketPath)
	if err != nil {
		return fmt.Errorf("connect runsc control socket for %s: %w", args.ID, err)
	}
	defer conn.Close()

	if err := callContextWithTimeout(ctx, conn, contMgrSetNetworkArgs, networkArgs, nil, 30*time.Second); err != nil {
		return fmt.Errorf("set network arguments for %s: %w", args.ID, err)
	}
	var files []*os.File
	havePagesFile := false
	if c.Options.AutomaticCheckpoints {
		in := args.prepared
		if in == nil {
			in, err = prepareAutomaticImage(imagePath)
			if err != nil {
				return err
			}
			defer in.close()
		}
		if store := c.Options.views; store != nil {
			if state.Sandbox.CheckpointPins != "" {
				return errors.New("retained restore cannot use checkpoint pins")
			}
			if err := store.acquire(args.ID, filepath.Dir(imagePath), in); err != nil {
				return err
			}
		} else if err := in.retain(state.Sandbox.CheckpointPins); err != nil {
			return err
		}
		files, havePagesFile = in.files, true
	} else {
		files, havePagesFile, err = openRestoreFiles(imagePath)
		if err != nil {
			return fmt.Errorf("open checkpoint files for %s: %w", args.ID, err)
		}
		defer closeFiles(files)
	}

	opts := &restoreOpts{
		AutoHead:      c.Options.AutomaticCheckpoints,
		payload:       filePayload{Files: files},
		HavePagesFile: havePagesFile,
		Background:    c.Options.BackgroundRestore || c.Options.LazyDemandOnly,
	}
	device, err := c.openPlatformDevice()
	if err != nil {
		return fmt.Errorf("open platform device for %s: %w", args.ID, err)
	}
	if device != nil {
		defer device.Close()
		opts.HaveDeviceFile = true
		opts.payload.Files = append(opts.payload.Files, device)
	}
	// Restore replaces the control server and can resume init before replying.
	// Open Wait's connection while the original listener is still available.
	waitConn, err := connectRPC(state.Sandbox.ControlSocketPath)
	if err != nil {
		logrus.WithError(err).Debugf("open runsc wait connection during restore for %s", args.ID)
	}
	return c.restoreAndWait(ctx, args.ID, conn, waitConn, opts)
}

func (c *Client) restoreAndWait(ctx context.Context, id string, restoreConn, waitConn *rpcClient, opts *restoreOpts) error {
	err := withRPCContext(ctx, restoreConn, func() error {
		if err := restoreConn.sendRequest(contMgrRestore, opts); err != nil {
			return err
		}
		waitConn = submitWait(id, waitConn)
		return restoreConn.readReply(contMgrRestore, nil)
	})
	if err != nil {
		if waitConn != nil {
			waitConn.Close()
		}
		return fmt.Errorf("restore root container %s: %w", id, err)
	}
	return c.storeStartupWait(id, waitConn)
}

// Queue the request while the caller owns the startup connection. The monitor
// consumes its reply, or reconnects if the runtime retired this connection.
func submitWait(id string, conn *rpcClient) *rpcClient {
	if conn != nil {
		if err := conn.sendRequest(contMgrWait, id); err != nil {
			logrus.WithError(err).Debugf("submit runsc wait during startup for %s", id)
			conn.Close()
			return nil
		}
	}
	return conn
}

func (c *Client) finishStart(id string, conn *rpcClient) error {
	return c.storeStartupWait(id, submitWait(id, conn))
}

func (c *Client) storeStartupWait(id string, conn *rpcClient) error {
	if err := c.markStateRunning(id); err != nil {
		if conn != nil {
			conn.Close()
		}
		return fmt.Errorf("mark runsc state running for %s: %w", id, err)
	}
	// A start can succeed without a queued wait (for example, after restore
	// has replaced the listener). Retire any unclaimed prior attempt too.
	var previous any
	if conn == nil {
		previous, _ = c.startupWaits.LoadAndDelete(id)
	} else {
		previous, _ = c.startupWaits.Swap(id, conn)
	}
	if previous != nil {
		previous.(*rpcClient).Close()
	}
	return nil
}

// automaticImage holds one pinned directory and its restore descriptors.
// runsc interprets the manifest and manages the generation.
type automaticImage struct {
	dir      int
	files    []*os.File
	info     []os.FileInfo
	manifest automaticManifest
	digest   string
}

func (a *automaticImage) close() {
	closeFiles(a.files)
	unix.Close(a.dir)
}

func prepareAutomaticImage(imagePath string) (*automaticImage, error) {
	return openAutomaticImage(imagePath, true)
}

// Publication needs only descriptor identities and the manifest. Read-ahead
// through a writable view can cause data reads and background rewrites.
func openAutomaticImage(imagePath string, warm bool) (*automaticImage, error) {
	dir := filepath.Dir(imagePath)
	if err := rejectIncomplete(dir); err != nil {
		return nil, err
	}
	dfd, err := unix.Open(filepath.Join(dir, "runsc"), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	a := &automaticImage{dir: dfd}
	names := []string{"manifest.json", checkpointImageName, checkpointPagesMetadataName, checkpointPagesName}
	for i := 0; i < len(names); i++ {
		name := names[i]
		flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
		// A publisher only needs the manifest bytes. Keep the other
		// identities pinned without opening additional data streams.
		if !warm && i > 0 {
			flags = unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW
		}
		fd, err := unix.Openat(dfd, name, flags, 0)
		if err != nil {
			a.close()
			return nil, fmt.Errorf("open %s: %w", name, err)
		}
		f := os.NewFile(uintptr(fd), name)
		a.files = append(a.files, f)
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			a.close()
			return nil, fmt.Errorf("invalid checkpoint file %s", name)
		}
		a.info = append(a.info, st)
		if i == 0 {
			if err := a.readManifest(); err != nil {
				a.close()
				return nil, err
			}
			for _, store := range a.manifest.Filestores {
				names = append(names, store.File)
			}
		}
		if i == 3 && st.Size() != a.manifest.Pages || i >= 4 && st.Size() != a.manifest.Filestores[i-4].Size {
			a.close()
			return nil, fmt.Errorf("checkpoint file %s differs from manifest", name)
		}
		if !warm {
			continue
		}
		// Warm only metadata and the two fingerprint blocks. Ignore
		// advisory errors and leave the pages stream entirely demand driven.
		if i < 3 && st.Size() > 0 {
			_ = unix.Fadvise(fd, 0, min(st.Size(), 1<<20), unix.FADV_WILLNEED)
		} else if i >= 4 && st.Size() >= 4096 {
			_ = unix.Fadvise(fd, 0, 4096, unix.FADV_WILLNEED)
			_ = unix.Fadvise(fd, st.Size()-4096, 4096, unix.FADV_WILLNEED)
		}
	}
	return a, nil
}

func (a *automaticImage) retain(pins string) error {
	if pins == "" {
		return nil
	}
	origin := filepath.Join(pins, "origin")
	if err := os.Mkdir(origin, 0700); err != nil {
		return err
	}
	for i := 3; i < len(a.files); i++ {
		f := a.files[i]
		retained, err := retainOrigin(a.dir, f, a.info[i], filepath.Join(origin, f.Name()))
		if err != nil {
			return err
		}
		if retained != f {
			a.files[i] = retained
			f.Close()
		}
	}
	return nil
}

// Keep the lazy readers alive when an unlink on another client would
// invalidate an open descriptor. runsc delete owns the instance directory.
func retainOrigin(dfd int, f *os.File, st os.FileInfo, path string) (*os.File, error) {
	if err := unix.Linkat(dfd, f.Name(), unix.AT_FDCWD, path, 0); err == nil {
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !os.SameFile(st, fi) {
			return nil, errors.New("checkpoint changed while retaining origin")
		}
		return f, nil
	} else if !errors.Is(err, unix.EXDEV) && !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EMLINK) && !errors.Is(err, unix.ENOSYS) {
		return nil, err
	}
	dst, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	_, err = io.CopyN(dst, f, st.Size())
	if err = errors.Join(err, dst.Close()); err != nil {
		return nil, err
	}
	return os.Open(path)
}

func openRestoreFiles(imagePath string) ([]*os.File, bool, error) {
	if err := rejectIncomplete(filepath.Dir(imagePath)); err != nil {
		return nil, false, err
	}
	image, err := os.Open(imagePath)
	if err != nil {
		return nil, false, fmt.Errorf("open checkpoint image: %w", err)
	}
	files := []*os.File{image}

	directory := filepath.Dir(imagePath)
	metadataPath := filepath.Join(directory, checkpointPagesMetadataName)
	pagesPath := filepath.Join(directory, checkpointPagesName)
	metadataExists, err := fileExists(metadataPath)
	if err != nil {
		closeFiles(files)
		return nil, false, err
	}
	pagesExist, err := fileExists(pagesPath)
	if err != nil {
		closeFiles(files)
		return nil, false, err
	}
	if metadataExists != pagesExist {
		closeFiles(files)
		return nil, false, fmt.Errorf(
			"incomplete checkpoint page files: %s exists=%t, %s exists=%t",
			checkpointPagesMetadataName,
			metadataExists,
			checkpointPagesName,
			pagesExist,
		)
	}
	if !metadataExists {
		return files, false, nil
	}

	for _, path := range []string{metadataPath, pagesPath} {
		file, err := os.Open(path)
		if err != nil {
			closeFiles(files)
			return nil, false, fmt.Errorf("open checkpoint page file %s: %w", path, err)
		}
		files = append(files, file)
	}
	return files, true, nil
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("stat checkpoint page file %s: %w", path, err)
}

func closeFiles(files []*os.File) {
	for _, file := range files {
		_ = file.Close()
	}
}

func (c *Client) openPlatformDevice() (*os.File, error) {
	if c.Options.Platform != "kvm" {
		return nil, nil
	}
	devicePath := c.Options.PlatformDevicePath
	if devicePath == "" {
		devicePath = "/dev/kvm"
	}
	device, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", devicePath, err)
	}
	return device, nil
}

func callContext(ctx context.Context, conn controlRPC, method string, arg, result any) error {
	return withRPCContext(ctx, conn, func() error { return conn.Call(method, arg, result) })
}

func withRPCContext(ctx context.Context, conn controlRPC, call func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		if interruptible, ok := conn.(interruptibleControlRPC); ok {
			_ = interruptible.Interrupt()
		} else {
			_ = conn.Close()
		}
		close(interrupted)
	})
	err := call()
	if !stop() {
		// The caller can close or reuse the FD as soon as we return.
		<-interrupted
		return ctx.Err()
	}
	return err
}

func callContextWithTimeout(ctx context.Context, conn controlRPC, method string, arg, result any, timeout time.Duration) error {
	start := time.Now()
	logrus.Debugf("runsc urpc call %s started", method)
	if timeout <= 0 {
		err := callContext(ctx, conn, method, arg, result)
		logrus.Debugf("runsc urpc call %s finished, cost: %v, err: %v", method, time.Since(start), err)
		return err
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := callContext(callCtx, conn, method, arg, result)
	logrus.Debugf("runsc urpc call %s finished, cost: %v, err: %v", method, time.Since(start), err)
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("urpc method %q timed out after %s: %w", method, time.Since(start), err)
	}
	return err
}

func (c *Client) Wait(ctx context.Context, id string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if pending, ok := c.startupWaits.LoadAndDelete(id); ok {
		conn := pending.(*rpcClient)
		var status *uint32
		err := withRPCContext(ctx, conn, func() error { return conn.readReply(contMgrWait, &status) })
		conn.Close()
		if err == nil {
			return decodeWaitStatus(status)
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		logrus.WithError(err).Debugf("reattach runsc wait for %s", id)
	}
	state, err := c.loadState(id)
	if err != nil {
		return 0, fmt.Errorf("load runsc state for %s: %w", id, err)
	}
	conn, err := connectRPC(state.Sandbox.ControlSocketPath)
	if err != nil {
		return 0, state.waitError(ctx, id, fmt.Errorf("connect runsc control socket for %s: %w", id, err))
	}
	defer conn.Close()

	var status *uint32
	if err := callContext(ctx, conn, contMgrWait, &id, &status); err != nil {
		return 0, state.waitError(ctx, id, err)
	}
	return decodeWaitStatus(status)
}

func decodeWaitStatus(raw *uint32) (int, error) {
	if raw == nil {
		return 0, errors.New("runsc wait response is missing the process status")
	}
	status := unix.WaitStatus(*raw)
	switch {
	case status.Exited():
		return status.ExitStatus(), nil
	case status.Signaled():
		return 128 + int(status.Signal()), nil
	default:
		return 0, fmt.Errorf("runsc wait returned nonterminal status %#x", *raw)
	}
}

// Delete delegates to runsc delete because that path is upstream's host-side
// cleanup boundary and calls Container.Destroy() internally.
func (c *Client) Delete(ctx context.Context, id string, force bool) error {
	if store := c.Options.views; store != nil {
		if pending, err := store.stopping(id); err != nil {
			return err
		} else if pending {
			return errors.New("CHECKPOINT_PUBLISH_PENDING")
		}
	}
	pending, _ := c.startupWaits.Load(id)
	args := append(c.globalArgs(), "delete")
	if force {
		args = append(args, "--force")
	}
	args = append(args, id)

	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.Env = runscCommandEnv(os.Environ())
	// A surviving child may inherit stdout/stderr even after the CLI is
	// killed. Bound pipe draining as well as the command's lifetime.
	cmd.WaitDelay = time.Second
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if !force || !isRunscNotFound(output) {
			return fmt.Errorf("runsc delete %s failed: %w: %s", id, err, string(output))
		}
	}
	if pending != nil && c.startupWaits.CompareAndDelete(id, pending) {
		pending.(*rpcClient).Close()
	}
	if c.Options.views != nil {
		return c.Options.views.release(id)
	}
	return nil
}

func isRunscNotFound(output []byte) bool {
	return bytes.Contains(output, []byte("does not exist")) || bytes.Contains(output, []byte("not found"))
}

// runsc names its native records <container ID>_sandbox:<sandbox ID>.state.
var nativeStateFilename = regexp.MustCompile(`^([\w+.-]+)_sandbox:[\w+.-]+\.state$`)

func (c *Client) ListJSON(ctx context.Context) ([]byte, error) {
	args := append(c.globalArgs(), "list", "--format", "json")
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.Env = runscCommandEnv(os.Environ())
	// Bound inherited pipes if a child outlives the canceled list process.
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if detail := outputSnippet(exitErr.Stderr); detail != "" {
				return nil, fmt.Errorf("runsc list failed: %w: %s", err, detail)
			}
		}
		return nil, fmt.Errorf("runsc list failed: %w", err)
	}
	// runsc's OCI State JSON omits CreatedAt. Read it from the persisted
	// container metadata so reconciliation does not erase the creation time.
	var states []map[string]json.RawMessage
	if err := json.Unmarshal(out, &states); err != nil {
		return nil, fmt.Errorf("parse runsc list: %w", err)
	}
	reported := make(map[string]bool, len(states))
	for _, state := range states {
		var id string
		if err := json.Unmarshal(state["id"], &id); err != nil || id == "" {
			continue
		}
		reported[id] = true
		data, err := os.ReadFile(c.stateFilePath(id))
		if err != nil {
			// A container may be deleted between list and reading metadata.
			logrus.WithError(err).WithField("sandbox_id", id).Debug("load runsc creation time")
			continue
		}
		var metadata struct {
			CreatedAt time.Time `json:"createdAt"`
		}
		if err := json.Unmarshal(data, &metadata); err != nil {
			logrus.WithError(err).WithField("sandbox_id", id).Warn("parse runsc creation time")
			continue
		}
		if !metadata.CreatedAt.IsZero() {
			state["created"], err = json.Marshal(metadata.CreatedAt.Format(time.RFC3339Nano))
			if err != nil {
				return nil, fmt.Errorf("encode runsc creation time: %w", err)
			}
		}
	}
	// A successful runsc list silently omits containers whose state it could
	// not load. Check membership without opening those records a second time.
	entries, err := os.ReadDir(c.RootDir)
	if err != nil {
		return nil, fmt.Errorf("enumerate runsc state directory: %w", err)
	}
	for _, entry := range entries {
		match := nativeStateFilename.FindStringSubmatch(entry.Name())
		if match == nil || reported[match[1]] {
			continue
		}
		id := match[1]
		states = append(states, map[string]json.RawMessage{
			"id":     json.RawMessage(strconv.Quote(id)),
			"status": json.RawMessage(`"unknown"`),
			"pid":    json.RawMessage(`-1`),
		})
		reported[id] = true
	}
	return json.Marshal(states)
}

type containerState struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Sandbox struct {
		ID                 string `json:"id"`
		CheckpointRecovery string `json:"checkpointRecovery"`
		CheckpointPins     string `json:"checkpointPins"`
		ControlSocketPath  string `json:"controlSocketPath"`
		Pid                int    `json:"pid"`
		PidIdentity        uint64 `json:"pidIdentity,omitempty"`
	} `json:"sandbox"`
}

func (c *Client) loadState(id string) (*containerState, error) {
	path := c.stateFilePath(id)
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var state containerState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("parse runsc state %s: %w", path, err)
	}
	if state.Sandbox.ControlSocketPath == "" {
		return nil, fmt.Errorf("state file %s does not contain sandbox.controlSocketPath", path)
	}
	return &state, nil
}

func (c *Client) stateFilePath(id string) string {
	return filepath.Join(c.RootDir, fmt.Sprintf("%s_sandbox:%s.state", id, id))
}

func (c *Client) markStateRunning(id string) error {
	path := c.stateFilePath(id)
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	// Decoding through float64 can round a pidfs inode and make a live
	// sentry look like a different process on the next Wait.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parse runsc state %s: %w", path, err)
	}
	if raw == nil {
		return fmt.Errorf("parse runsc state %s: expected JSON object", path)
	}
	raw["status"] = json.RawMessage(`"running"`)

	out, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("encode runsc state %s: %w", path, err)
	}

	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0640
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
