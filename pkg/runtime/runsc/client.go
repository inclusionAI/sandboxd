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

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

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
	startupWaits sync.Map // sandbox ID -> *rpcClient
	casCache     *TenantCASCache
	rwfsCache    *TenantCASCache
	casSessionID string
}

type checkpointTenantCtxKey struct{}

func withCheckpointTenant(ctx context.Context, tenantID string) context.Context {
	if tenantID == "" {
		return ctx
	}
	return context.WithValue(ctx, checkpointTenantCtxKey{}, tenantID)
}

func checkpointTenantFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(checkpointTenantCtxKey{}).(string); ok {
		return v
	}
	return ""
}

type Options struct {
	checkpointRoots           checkpointRoots
	ExtraArgs                 []string
	Platform                  string
	FilestoreDir              string
	OverlayTmpfsSize          string
	DebugLogPath              string
	IgnoreCgroups             bool
	PlatformDevicePath        string
	CheckpointDirectIO        bool
	LazyDemandOnly            bool
	RestoreMapUnit            uint64
	ExcludeCommittedZeroPages bool
	MemoryDirtyTracking       bool
	BackgroundRestore         bool
	ReflinkFilestores         bool
	IncrementalFilestores     bool
	CASPoolDir                string
	MemoryCASMode             string
	MemoryCASCompression      string
	MaxPacksPerSnapshot       int
	FilestoreFormat           string
}

type StartArgs struct {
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
	// FilestoreCASOrigin points to a `cas-indexed` filestores/ directory when
	// restoring via RestoreOpts deferred CAS baseline (instead of FilestoreAdoptDir).
	FilestoreCASOrigin string
	ManagedFilestores  bool
	TenantID           string
	Network            NetworkConfig
}

func NewClient(binary, rootDir string) *Client {
	return NewClientWithOptions(binary, rootDir, Options{})
}

func NewClientWithOptions(binary, rootDir string, options Options) *Client {
	if options.ExtraArgs == nil {
		options.ExtraArgs = []string{"--net-raw=true"}
	}
	return &Client{
		Binary:       binary,
		RootDir:      rootDir,
		Options:      options,
		casCache:     newTenantCASCache(defaultCASIndexMaxEntries),
		rwfsCache:    newTenantCASCache(defaultCASIndexMaxEntries),
		casSessionID: uuid.NewString(),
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
	if c.Options.IncrementalFilestores || c.Options.ReflinkFilestores || args.ManagedFilestores || args.FilestoreAdoptDir != "" {
		// Older kernels require identical mount objects for FICLONE. Fresh
		// backing files must use the launcher's mount, like checkpoint files.
		cmdArgs = append(cmdArgs, "--filestore-parent-mountns=true")
	}
	if args.FilestoreAdoptDir != "" {
		cmdArgs = append(cmdArgs, "--filestore-adopt-dir="+args.FilestoreAdoptDir)
		if c.Options.IncrementalFilestores {
			cmdArgs = append(cmdArgs, "--filestore-lazy-restore=lazy")
		} else {
			cmdArgs = append(cmdArgs, "--filestore-clone-on-adopt=true")
		}
	}
	if c.Options.IncrementalFilestores {
		if args.ManagedFilestores {
			return fmt.Errorf("incremental checkpoint supports a single root filestore")
		}
		origin := args.FilestoreAdoptDir
		if origin == "" {
			origin = args.FilestoreCASOrigin
		}
		if err := c.createGenerationState(args.ID, origin); err != nil {
			return err
		}
		defer func() {
			if retErr != nil {
				_ = c.removeGenerationState(args.ID)
			}
		}()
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
	cmd.Env = os.Environ()
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	start := time.Now()
	logrus.Debugf("runsc create command started, id: %s, args: %v", args.ID, cmdArgs)
	// A daemon running as PID 1 would otherwise inherit detached runsc
	// children on ordinary starts too. Isolate their waits from os/exec.
	if args.ObserveRestoreExit || os.Getpid() == 1 {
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
		case "--memory-dirty-tracking", "--root", "--platform", "--network", "--overlay2", "--ignore-cgroups", "--debug-log", "--bundle", "--filestore-adopt-dir", "--filestore-clone-on-adopt", "--filestore-lazy-restore", "--filestore-parent-mountns", "--allow-rootfs-tar-annotation", "--restore-spec-validation":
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
	case "--log", "--debug-log", "--panic-log", "--coverage-report", "--pcap-log", "--final-metrics-log", "--profiling-metrics-log", "--profile-block", "--profile-cpu", "--profile-heap", "--profile-mutex", "--trace", "--pod-init-config", "--shared-root", "--TESTONLY-autosave-image-path":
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
	if c.Options.MemoryDirtyTracking {
		args = append(args, "--memory-dirty-tracking=write-protect")
	}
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

// Start configures external networking with a cached TAP FD and starts the root
// container through gVisor's existing control RPCs.
func (c *Client) Start(ctx context.Context, args StartArgs) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	logrus.Debugf("runsc start rpc flow started, id: %s", args.ID)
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

	networkArgs, err := BuildNetworkArgs(args.Network, tap)
	if err != nil {
		return err
	}
	logrus.Debugf("runsc start built network args, id: %s", args.ID)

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
	if err := callContextWithTimeout(ctx, conn, contMgrRootContainerStart, &args.ID, nil, 30*time.Second); err != nil {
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
	if c.Options.ExcludeCommittedZeroPages {
		args = append(args, "--exclude-committed-zero-pages")
	}
	if state, err := c.hasGenerationState(id); err != nil {
		return err
	} else if state {
		return c.captureGeneration(ctx, id, imageDir, args)
	}
	reflink, err := c.useReflinkCheckpoint(id)
	if err != nil {
		return err
	}
	if reflink {
		args = append(args,
			"--skip-filestore-pages",
			"--filestore-snapshot-dir="+filepath.Join(imageDir, filestoreDirectoryName),
		)
	}
	useCASPages := !compress && c.Options.MemoryCASMode == "tenant_cas"
	targetImageDir := imageDir
	var localStageDir string
	if useCASPages && filepath.IsAbs(c.Options.FilestoreDir) {
		var mkErr error
		localStageDir, mkErr = os.MkdirTemp(c.Options.FilestoreDir, ".cas-stage-")
		if mkErr != nil {
			return fmt.Errorf("create local CAS stage dir: %w", mkErr)
		}
		defer os.RemoveAll(localStageDir)
		targetImageDir = localStageDir
	}
	args = append(args, "--image-path", targetImageDir, id)
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("runsc checkpoint %s failed: %w: %s", id, err, strings.TrimSpace(string(output)))
	}
	if useCASPages {
		if localStageDir != "" {
			for _, name := range []string{checkpointImageName, checkpointPagesMetadataName} {
				src := filepath.Join(localStageDir, name)
				if err := copyCheckpointFile(src, filepath.Join(imageDir, name)); err != nil {
					return fmt.Errorf("publish %s: %w", name, err)
				}
			}
		}
		pagesPath := filepath.Join(targetImageDir, checkpointPagesName)
		if _, err := os.Stat(pagesPath); err == nil {
			tenantID := checkpointTenantFromContext(ctx)
			if _, err := PublishMemoryPagesCAS(
				c.casCache,
				c.Options.CASPoolDir,
				tenantID,
				c.casSessionID,
				pagesPath,
				imageDir,
				c.Options.MemoryCASCompression,
				c.Options.MaxPacksPerSnapshot,
			); err != nil {
				return fmt.Errorf("publish CAS memory pages: %w", err)
			}
			if localStageDir == "" {
				_ = os.Remove(pagesPath)
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if reflink {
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

type restoreOpts struct {
	MemoryGeneration string      `json:"memory_generation,omitempty"`
	payload          filePayload `json:"-"`

	HavePagesFile         bool
	HaveDeviceFile        bool
	Background            bool
	IndexedPages          bool `json:"indexed_pages"`
	PagesPackCount        int  `json:"pages_pack_count"`
	FilestoreCAS          bool `json:"filestore_cas"`
	FilestoreCASPackCount int  `json:"filestore_cas_pack_count"`
	UseCheckpointGofer    bool `json:"use_checkpoint_gofer"`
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

	state, err := c.loadState(args.ID)
	if err != nil {
		return fmt.Errorf("load runsc state for %s: %w", args.ID, err)
	}
	tap, err := OpenTAP(*args.Network.Interface)
	if err != nil {
		return err
	}
	defer tap.Close()

	networkArgs, err := BuildNetworkArgs(args.Network, tap)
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
	opts, err := c.openMemoryRestore(imagePath, args.TenantID)
	if err != nil {
		return fmt.Errorf("open checkpoint files for %s: %w", args.ID, err)
	}
	// Optional RWFS and platform files are appended in wire order below.
	defer func() { closeFiles(opts.payload.Files) }()
	checkpointDir := filepath.Dir(imagePath)
	isFilestoreCAS, fsIdxFile, fsPackFiles, err := OpenFilestoreCASRestoreFiles(c.rwfsCache, c.Options.CASPoolDir, args.TenantID, checkpointDir)
	if err != nil {
		return fmt.Errorf("open RWFS CAS files for %s: %w", args.ID, err)
	}
	if isFilestoreCAS {
		opts.FilestoreCAS = true
		opts.FilestoreCASPackCount = len(fsPackFiles)
		opts.payload.Files = append(opts.payload.Files, fsIdxFile)
		opts.payload.Files = append(opts.payload.Files, fsPackFiles...)
	}
	device, err := c.openPlatformDevice()
	if err != nil {
		return fmt.Errorf("open platform device for %s: %w", args.ID, err)
	}
	if device != nil {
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

func (c *Client) openMemoryRestore(imagePath, tenantID string) (*restoreOpts, error) {
	directory := filepath.Dir(imagePath)
	indexFile, packFiles, refs, isIndexed, err := OpenIndexedRestoreFiles(c.casCache, directory, c.Options.CASPoolDir, tenantID)
	if err != nil {
		return nil, err
	}
	opts := &restoreOpts{Background: c.Options.BackgroundRestore || c.Options.LazyDemandOnly}
	if !isIndexed {
		if pending, err := fileExists(filepath.Join(directory, memoryDeltaName)); err != nil {
			return nil, err
		} else if pending {
			return nil, fmt.Errorf("unpublished memory delta cannot be restored")
		}
		root, err := os.OpenRoot(directory)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		files, havePages, err := openRestoreFiles(root, filepath.Base(imagePath))
		if err != nil {
			return nil, err
		}
		if havePages && c.Options.MemoryDirtyTracking {
			r, err := readCompleteMemoryReceipt(root)
			if err == nil && r.Memory != nil {
				err = r.validatePages(files[2])
				opts.MemoryGeneration = r.Generation
			}
			if err != nil {
				closeFiles(files)
				return nil, err
			}
		}
		opts.payload.Files, opts.HavePagesFile = files, havePages
		return opts, nil
	}

	image, err := os.Open(imagePath)
	if err != nil {
		_ = indexFile.Close()
		closeFiles(packFiles)
		return nil, fmt.Errorf("open checkpoint image: %w", err)
	}
	metadataPath := filepath.Join(directory, checkpointPagesMetadataName)
	metadataFile, err := os.Open(metadataPath)
	if err != nil {
		_ = image.Close()
		_ = indexFile.Close()
		closeFiles(packFiles)
		return nil, fmt.Errorf("open checkpoint page metadata %s: %w", metadataPath, err)
	}
	files := make([]*os.File, 0, 3+len(packFiles))
	files = append(files, image, metadataFile, indexFile)
	files = append(files, packFiles...)
	opts.payload.Files = files
	opts.HavePagesFile = true
	opts.IndexedPages = true
	opts.PagesPackCount = len(packFiles)
	if c.Options.MemoryDirtyTracking {
		// Same value as runsc restore --memory-generation. Keep the generation
		// coupled to the validated manifest that supplied the donated FDs.
		opts.MemoryGeneration = refs.Memory.Generation
	}
	return opts, nil
}

func openRestoreFiles(root *os.Root, imagePath string) ([]*os.File, bool, error) {
	image, err := root.Open(imagePath)
	if err != nil {
		return nil, false, fmt.Errorf("open checkpoint image: %w", err)
	}
	files := []*os.File{image}

	metadata, metaErr := root.Open(checkpointPagesMetadataName)
	if metaErr != nil && !errors.Is(metaErr, os.ErrNotExist) {
		closeFiles(files)
		return nil, false, metaErr
	}
	if metadata != nil {
		files = append(files, metadata)
	}
	pages, err := root.Open(checkpointPagesName)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		closeFiles(files)
		return nil, false, err
	}
	if pages != nil {
		files = append(files, pages)
	}
	if (metadata == nil) != (pages == nil) {
		closeFiles(files)
		return nil, false, fmt.Errorf(
			"incomplete checkpoint page files: %s exists=%t, %s exists=%t",
			checkpointPagesMetadataName,
			metadata != nil,
			checkpointPagesName,
			pages != nil,
		)
	}
	return files, pages != nil, nil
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
		return 0, fmt.Errorf("connect runsc control socket for %s: %w", id, err)
	}
	defer conn.Close()

	var status *uint32
	if err := callContext(ctx, conn, contMgrWait, &id, &status); err != nil {
		return 0, err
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
	pending, _ := c.startupWaits.Load(id)
	args := append(c.globalArgs(), "delete")
	if force {
		args = append(args, "--force")
	}
	args = append(args, id)

	cmd := exec.CommandContext(ctx, c.Binary, args...)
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
	return c.removeGenerationState(id)
}

func isRunscNotFound(output []byte) bool {
	return bytes.Contains(output, []byte("does not exist")) || bytes.Contains(output, []byte("not found"))
}

// runsc names its native records <container ID>_sandbox:<sandbox ID>.state.
var nativeStateFilename = regexp.MustCompile(`^([\w+.-]+)_sandbox:[\w+.-]+\.state$`)

func (c *Client) ListJSON(ctx context.Context) ([]byte, error) {
	args := append(c.globalArgs(), "list", "--format", "json")
	cmd := exec.CommandContext(ctx, c.Binary, args...)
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
		ID                string `json:"id"`
		ControlSocketPath string `json:"controlSocketPath"`
		Pid               int    `json:"pid"`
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

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parse runsc state %s: %w", path, err)
	}
	raw["status"] = "running"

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
