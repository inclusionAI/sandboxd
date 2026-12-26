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
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	runtimeapi "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewRunscHandlerUsesSharedLogFile(t *testing.T) {
	baseDir := t.TempDir()
	rootDir := filepath.Join(baseDir, "sandboxd", "root")
	cfg := config.Config{RootDir: rootDir}
	cfg.RuntimeConfig.FilestoreDir = filepath.Join(baseDir, "filestore")
	handler, err := NewHandler(cfg, "/usr/local/bin/runsc", nil)
	assert.NoError(t, err)

	client, ok := handler.runsc.(*Client)
	if !ok {
		t.Fatalf("runsc client has unexpected type %T", handler.runsc)
	}
	assert.Equal(t, filepath.Join(baseDir, "logs", config.RuntimeNameRunsc, "runsc.log"), client.Options.DebugLogPath)
	assert.Equal(t, config.RunscPlatformSystrap, client.Options.Platform)
}

func TestNewRunscHandlerPropagatesCheckpointOptions(t *testing.T) {
	for _, mode := range []string{"full", "incremental"} {
		for _, background := range []bool{false, true} {
			t.Run(fmt.Sprintf("mode=%s/background=%t", mode, background), func(t *testing.T) {
				base := t.TempDir()
				cfg := config.Config{RootDir: filepath.Join(base, "sandboxd", "root")}
				cfg.RuntimeConfig.FilestoreDir = filepath.Join(base, "filestore")
				cfg.RuntimeConfig.Runsc.CheckpointMode = mode
				bin := filepath.Join(base, "runsc")
				assert.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\necho --checkpoint-mode filestores-v2\n"), 0755))
				cfg.RuntimeConfig.Runsc.CheckpointDirectIO = true
				cfg.RuntimeConfig.Runsc.BackgroundRestore = background
				handler, err := NewHandler(cfg, bin, nil)
				if !assert.NoError(t, err) {
					return
				}
				client := handler.runsc.(*Client)
				assert.True(t, client.Options.CheckpointDirectIO)
				assert.Equal(t, background, client.Options.BackgroundRestore)
				assert.Equal(t, mode == "incremental", client.Options.AutomaticCheckpoints)
			})
		}
	}
}

func TestNewRunscHandlerPropagatesIgnoreCgroups(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "sandboxd", "root")
	cfg := config.Config{RootDir: rootDir}
	cfg.DisableCgroup = true
	cfg.RuntimeConfig.FilestoreDir = filepath.Join(t.TempDir(), "filestore")
	handler, err := NewHandler(cfg, "/usr/local/bin/runsc", nil)
	assert.NoError(t, err)

	client := handler.runsc.(*Client)
	assert.True(t, client.Options.IgnoreCgroups)
}

func TestNewRunscHandlerPropagatesKVMPlatform(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "sandboxd", "root")
	cfg := config.Config{RootDir: rootDir}
	cfg.RuntimeConfig.FilestoreDir = filepath.Join(t.TempDir(), "filestore")
	cfg.RuntimeConfig.Runsc.Platform = config.RunscPlatformKVM
	cfg.RuntimeConfig.Runsc.ExtraArgs = []string{"--net-raw=true", "--allow-packet-socket-write=true"}
	handler, err := NewHandler(cfg, "/usr/local/bin/runsc", nil)
	assert.NoError(t, err)

	client := handler.runsc.(*Client)
	assert.Equal(t, config.RunscPlatformKVM, client.Options.Platform)
	assert.Equal(t, cfg.RuntimeConfig.Runsc.ExtraArgs, client.Options.ExtraArgs)
}

func TestNewRunscHandlerRejectsInvalidPlatform(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "sandboxd", "root")
	cfg := config.Config{RootDir: rootDir}
	cfg.RuntimeConfig.FilestoreDir = filepath.Join(t.TempDir(), "filestore")
	cfg.RuntimeConfig.Runsc.Platform = "ptrace"
	_, err := NewHandler(cfg, "/usr/local/bin/runsc", nil)
	assert.ErrorContains(t, err, "runsc platform must be")
}

func TestRunscProbeChecksModeValue(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "runsc")
	require.NoError(t, os.WriteFile(bin, []byte(`#!/bin/sh
case "$1" in
  --checkpoint-mode=incremental) exit 128 ;;
  *) echo --checkpoint-mode filestores-v2 ;;
esac
`), 0755))
	require.ErrorContains(t, probeRunscFlags(context.Background(), bin, false, false, true, false), "--checkpoint-mode=incremental")
}

func TestRunscProbeRejectsSingleStoreIncremental(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "runsc")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\necho --checkpoint-mode\n"), 0755))
	require.ErrorContains(t, probeRunscFlags(t.Context(), bin, false, false, true, false), "filestores-v2")
	require.NoError(t, probeRunscFlags(t.Context(), bin, false, false, false, false))
}

func TestNewRunscHandlerRejectsMissingFilestore(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "sandboxd", "root")
	_, err := NewHandler(config.Config{RootDir: rootDir}, "/usr/local/bin/runsc", nil)
	assert.ErrorContains(t, err, "plugin.runtime.filestore_dir")
}

func TestNewRunscHandlerNormalizesRelativeFilestoreDir(t *testing.T) {
	base := t.TempDir()
	fsDir := filepath.Join(base, "rel-cache")
	if err := os.MkdirAll(fsDir, 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(base, "fake-runsc")
	script := `#!/bin/sh
case "$*" in
  *"--help"*|*"flags"*)
    echo --checkpoint-mode filestores-v2
    ;;
esac
exit 0
`
	if err := os.WriteFile(bin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)

	cfg := config.Config{RootDir: filepath.Join(base, "root")}
	cfg.RuntimeConfig.FilestoreDir = "rel-cache"
	cfg.RuntimeConfig.Runsc.CheckpointMode = "incremental"
	cfg.RuntimeConfig.Runsc.Platform = config.RunscPlatformSystrap

	handler, err := NewHandler(cfg, bin, nil)
	if !assert.NoError(t, err) {
		return
	}
	client := handler.runsc.(*Client)
	assert.True(t, filepath.IsAbs(handler.filestoreDir))
	assert.Equal(t, fsDir, handler.filestoreDir)
	assert.Equal(t, fsDir, client.Options.FilestoreDir)

	for _, seeded := range []bool{false, true} {
		t.Run(fmt.Sprintf("seeded=%t", seeded), func(t *testing.T) {
			id := fmt.Sprintf("sbox-rel-%t", seeded)
			bundle := filepath.Join(base, "bundle-"+id)
			if err := os.MkdirAll(bundle, 0700); err != nil {
				t.Fatal(err)
			}
			err := client.Create(context.Background(), StartArgs{
				ID:           id,
				BundleDir:    bundle,
				UserStdout:   filepath.Join(bundle, "out"),
				UserStderr:   filepath.Join(bundle, "err"),
				SeededRootfs: seeded,
			})
			assert.NoError(t, err)
			assert.True(t, client.Options.AutomaticCheckpoints)
			assert.NoDirExists(t, filepath.Join(fsDir, ".generations"))
			assert.NoError(t, client.Delete(context.Background(), id, true))
		})
	}
}
func TestRunscHandlerDoesNotPrepareNVProxyRootfsForGenericSpecUpdates(t *testing.T) {
	bundleRoot := t.TempDir()
	bundlePath := filepath.Join(bundleRoot, "sbox-generic-updates")
	assert.NoError(t, os.MkdirAll(bundlePath, 0755))

	originalMount := mountRunscNVProxyOverlay
	t.Cleanup(func() { mountRunscNVProxyOverlay = originalMount })
	mountRunscNVProxyOverlay = func(_, _, _, _ string, _ bool) error {
		return errors.New("unexpected nvproxy overlay")
	}

	handler := &Handler{
		runsc:                  successfulRunscClient{},
		ociLoader:              staticOciLoader{bundlePath: bundlePath, spec: &runtimecore.Spec{Root: &runtimecore.Root{Path: t.TempDir()}}},
		rootfsOverlayTmpfsSize: "10G",
		filestoreDir:           t.TempDir(),
		sandboxRoot:            bundleRoot,
		mountEROFS:             mountRunscNVProxyEROFSImage,
	}
	err := handler.Start(context.Background(), runtimecore.StartConfig{
		ID:          "sbox-generic-updates",
		Network:     &networkmanager.NetResource{},
		SpecUpdates: &runtimecore.SpecUpdates{Annotations: map[string]string{"example": "value"}},
	})
	assert.NoError(t, err)
}

func TestRunscHandlerMountsRootfsImageForNVProxy(t *testing.T) {
	bundleRoot := t.TempDir()
	rootfsImage := filepath.Join(t.TempDir(), "rootfs.img")
	assert.NoError(t, os.WriteFile(rootfsImage, []byte("erofs-placeholder"), 0644))

	loader, err := runtimecore.NewBundleLoader("", bundleRoot)
	assert.NoError(t, err)

	originalMount := mountRunscNVProxyOverlay
	originalImageMount := mountRunscNVProxyEROFSImage
	originalUnmount := unmountRunscNVProxyPath
	t.Cleanup(func() {
		mountRunscNVProxyOverlay = originalMount
		mountRunscNVProxyEROFSImage = originalImageMount
		unmountRunscNVProxyPath = originalUnmount
	})
	var lowerDir string
	mountRunscNVProxyOverlay = func(lower, _, _, _ string, _ bool) error {
		lowerDir = lower
		return nil
	}
	var mountedImage, mountedImageTarget string
	mountRunscNVProxyEROFSImage = func(source, target string) error {
		mountedImage, mountedImageTarget = source, target
		return nil
	}
	unmountRunscNVProxyPath = func(string, int) error { return syscall.EINVAL }

	handler := &Handler{
		runsc:                  successfulRunscClient{},
		ociLoader:              loader,
		rootfsOverlayTmpfsSize: "10G",
		filestoreDir:           t.TempDir(),
		sandboxRoot:            bundleRoot,
		mountEROFS:             mountRunscNVProxyEROFSImage,
	}
	err = handler.Start(context.Background(), runtimecore.StartConfig{
		ID:         "sbox-rootfs-image",
		Rootfs:     rootfsImage,
		CgroupPath: "/akernel/sbox-rootfs-image",
		Network:    &networkmanager.NetResource{},
		Resources:  &runtimeapi.LinuxSandboxResources{},
		SpecUpdates: &runtimecore.SpecUpdates{
			RequiresHostWritableRootfs: true,
		},
	})
	assert.NoError(t, err)
	expectedLower := filepath.Join(bundleRoot, "sbox-rootfs-image", runscNVProxyLowerDir)
	assert.Equal(t, rootfsImage, mountedImage)
	assert.Equal(t, expectedLower, mountedImageTarget)
	assert.Equal(t, expectedLower, lowerDir)
}

type staticOciLoader struct {
	bundlePath string
	spec       *runtimecore.Spec
}

func (l staticOciLoader) GenerateOci(runtimecore.OciLoadOptions) (string, *runtimecore.Spec, error) {
	return l.bundlePath, l.spec, nil
}

type successfulRunscClient struct{}

func (successfulRunscClient) Create(context.Context, StartArgs) error { return nil }
func (successfulRunscClient) Start(context.Context, StartArgs) error  { return nil }
func (successfulRunscClient) Checkpoint(context.Context, string, string, bool, bool) error {
	return nil
}
func (successfulRunscClient) Restore(context.Context, StartArgs, string) error {
	return nil
}
func (successfulRunscClient) Wait(context.Context, string) (int, error)  { return 0, nil }
func (successfulRunscClient) Delete(context.Context, string, bool) error { return nil }
func (successfulRunscClient) ListJSON(context.Context) ([]byte, error)   { return []byte("[]"), nil }

func TestRunscHandlerResolvesWritableLayerOverlay(t *testing.T) {
	rootDir := filepath.Join(t.TempDir(), "sandboxd", "root")
	cfg := config.Config{RootDir: rootDir}
	cfg.RuntimeConfig.FilestoreDir = "/home/akernel/xfs"
	cfg.RuntimeConfig.OverlayTmpfsSize = "10G"
	handler, err := NewHandler(cfg, "/usr/local/bin/runsc", nil)
	assert.NoError(t, err)

	overlay, size, err := handler.resolveRootOverlay(2 << 30)
	assert.NoError(t, err)
	assert.Equal(t, "root:dir=/home/akernel/xfs,size=2147483648", overlay)
	assert.Equal(t, "2147483648", size)

	overlay, size, err = handler.resolveRootOverlay(0)
	assert.NoError(t, err)
	assert.Equal(t, "root:dir=/home/akernel/xfs,size=10G", overlay)
	assert.Equal(t, "10G", size)
}

// Checkpoint dependencies must outlive the source bundle and remain reusable.
func TestManagedHostsCheckpointDependencies(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	bundles, lower := t.TempDir(), t.TempDir()
	check(os.Mkdir(filepath.Join(lower, "etc"), 0755))
	fixture := func(id string) (*Handler, runtimecore.StartConfig, string) {
		t.Helper()
		bundle := filepath.Join(bundles, id)
		check(os.Mkdir(bundle, 0755))
		h := &Handler{
			runsc: successfulRunscClient{}, sandboxRoot: bundles, filestoreDir: t.TempDir(),
			ociLoader: staticOciLoader{bundlePath: bundle, spec: &runtimecore.Spec{Root: &runtimecore.Root{Path: lower}}},
		}
		start := runtimecore.StartConfig{
			ID: id, Network: &networkmanager.NetResource{},
			ManagedHosts: &runtimecore.ManagedHostsState{Version: runtimecore.ManagedHostsVersion, Runtime: "runsc", Layout: runtimecore.HostsLayoutPrivateRootfs},
			InitialFiles: []runtimecore.InitialFile{{Path: "/etc/hosts", Content: []byte("initial-host\n"), Mode: 0644}},
		}
		return h, start, bundle
	}
	h, start, bundle := fixture("source")
	check(h.Start(ctx, start))
	assert.Nil(t, start.ManagedHosts.Seed, "Start must not mutate caller state")
	original, err := runtimecore.ReadManagedHostsState(bundle)
	check(err)
	seed, err := readHostsSeed(bundle, original)
	check(err)
	checkpoint := filepath.Join(t.TempDir(), "first")
	// A replacement Handler must recover all initialization state from disk.
	restarted := &Handler{runsc: successfulRunscClient{}, sandboxRoot: bundles}
	check(restarted.Checkpoint(ctx, runtimecore.CheckpointConfig{ID: start.ID, Directory: checkpoint}))
	saved, err := runtimecore.ReadManagedHostsState(checkpoint)
	check(err)
	assert.Equal(t, original, saved)
	check(os.RemoveAll(bundle))

	target, restore, targetBundle := fixture("target")
	restore.InitialFiles, restore.ManagedHosts, restore.CheckpointDir = nil, nil, checkpoint
	check(target.Restore(ctx, restore))
	restored, err := runtimecore.ReadManagedHostsState(targetBundle)
	check(err)
	assert.Equal(t, saved, restored)
	restoredSeed, err := readHostsSeed(targetBundle, restored)
	check(err)
	assert.Equal(t, seed, restoredSeed, "Restore must copy the saved seed without initialization")
	second := filepath.Join(t.TempDir(), "second")
	check(restarted.Checkpoint(ctx, runtimecore.CheckpointConfig{ID: restore.ID, Directory: second}))
	repeated, err := runtimecore.ReadManagedHostsState(second)
	check(err)
	assert.Equal(t, saved, repeated)
	repeatedSeed, err := readHostsSeed(second, repeated)
	check(err)
	assert.Equal(t, seed, repeatedSeed)

	check(os.WriteFile(filepath.Join(checkpoint, runtimecore.RootfsSeedName), []byte("corrupted"), 0600))
	rejected, badRestore, rejectedBundle := fixture("rejected")
	badRestore.InitialFiles, badRestore.ManagedHosts, badRestore.CheckpointDir = nil, nil, checkpoint
	assert.ErrorContains(t, rejected.Restore(ctx, badRestore), "SHA-256 mismatch")
	_, err = os.Lstat(filepath.Join(rejectedBundle, runtimecore.RootfsSeedName))
	assert.ErrorIs(t, err, os.ErrNotExist, "failed restore must not leave seed artifacts")
}

// Persistence must finish before deletion. Only a completed native save
// permits resuming when persistence fails.
func TestFilesystemPausePersistsBeforeStop(t *testing.T) {
	saveErr := errors.New("native save result is unknown")
	syncErr := errors.New("injected sync failure")
	stopErr := errors.New("sandbox deletion was not confirmed")
	for _, test := range []struct {
		name      string
		saveError error
		syncError error
		stopError error
		running   bool
		events    []string
	}{
		{name: "success", events: []string{"pause", "fscheckpoint", "sync", "delete"}},
		{name: "sync failure", syncError: syncErr, running: true, events: []string{"pause", "fscheckpoint", "sync", "resume"}},
		{name: "uncertain save", saveError: saveErr, events: []string{"pause", "fscheckpoint"}},
		{name: "uncertain stop", stopError: stopErr, events: []string{"pause", "fscheckpoint", "sync", "delete"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			bundle := filepath.Join(root, "source")
			if err := os.Mkdir(bundle, 0700); err != nil {
				t.Fatal(err)
			}
			spec := &runtimecore.Spec{
				Root: &runtimecore.Root{Path: "rootfs"},
				Annotations: map[string]string{
					runtimecore.GVisorRootfsAnnotationPrefix + "type":    "erofs",
					runtimecore.GVisorRootfsAnnotationPrefix + "source":  "/base.erofs",
					runtimecore.GVisorRootfsAnnotationPrefix + "overlay": "dir=/filestore",
				},
			}
			if err := writeRunscNVProxySpec(filepath.Join(bundle, "config.json"), spec); err != nil {
				t.Fatal(err)
			}
			hosts := &runtimecore.ManagedHostsState{
				Version: runtimecore.ManagedHostsVersion, Runtime: config.RuntimeNameRunsc,
				Layout: runtimecore.HostsLayoutMaterializedRootfs,
			}
			if err := runtimecore.WriteManagedHostsState(bundle, hosts); err != nil {
				t.Fatal(err)
			}
			capture := t.TempDir()
			client := &recordingFilesystemRunsc{dir: capture, saveError: test.saveError, stopError: test.stopError}
			handler := &Handler{runsc: client, sandboxRoot: root, filesystemCheckpoint: true}
			err := handler.Checkpoint(t.Context(), runtimecore.CheckpointConfig{
				ID: "source", Directory: capture,
				Filesystem: true,
				PersistFilesystem: func(context.Context) error {
					saved, err := runtimecore.ReadManagedHostsState(capture)
					assert.NoError(t, err)
					assert.Equal(t, hosts, saved)
					client.events = append(client.events, "sync")
					return test.syncError
				},
			})
			switch {
			case test.saveError != nil:
				assert.ErrorIs(t, err, test.saveError)
			case test.syncError != nil:
				assert.ErrorIs(t, err, test.syncError)
			case test.stopError != nil:
				assert.ErrorIs(t, err, test.stopError)
				assert.ErrorIs(t, err, runtimecore.ErrCheckpointSourceStopPending)
			default:
				assert.NoError(t, err)
			}
			assert.Equal(t, test.running, errors.Is(err, runtimecore.ErrCheckpointSourceRunning))
			assert.Equal(t, test.events, client.events)
		})
	}
}

func TestFilesystemStartCleansUpAfterCanceledRestoreWait(t *testing.T) {
	bundles := t.TempDir()
	bundle := filepath.Join(bundles, "target")
	if err := os.Mkdir(bundle, 0700); err != nil {
		t.Fatal(err)
	}
	artifact := t.TempDir()
	for _, name := range []string{"fscheckpoint.pb", "multitar.img", "pages_meta.img", "pages.img"} {
		if err := os.WriteFile(filepath.Join(artifact, name), []byte("saved"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	hosts := &runtimecore.ManagedHostsState{
		Version: runtimecore.ManagedHostsVersion, Runtime: config.RuntimeNameRunsc,
		Layout: runtimecore.HostsLayoutMaterializedRootfs,
	}
	if err := runtimecore.WriteManagedHostsState(artifact, hosts); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := &cancelingFilesystemStart{cancel: cancel}
	rootfs := t.TempDir()
	prefix := runtimecore.GVisorRootfsAnnotationPrefix
	h := &Handler{
		runsc: client, sandboxRoot: bundles, filestoreDir: t.TempDir(), filesystemCheckpoint: true,
		ociLoader: staticOciLoader{bundlePath: bundle, spec: &runtimecore.Spec{
			Root: &runtimecore.Root{Path: rootfs},
			Annotations: map[string]string{
				prefix + "type": "erofs", prefix + "source": "/base.erofs", prefix + "overlay": "dir=/filestore",
			},
		}},
	}
	err := h.Start(ctx, runtimecore.StartConfig{
		ID: "target", Network: &networkmanager.NetResource{}, FilesystemDir: artifact, ManagedHosts: hosts,
	})
	assert.ErrorIs(t, err, context.Canceled)
	assert.ErrorContains(t, err, "injected delete failure")
	assert.True(t, client.cleanupStarted)
	assert.True(t, client.cleanupBounded)
}

type cancelingFilesystemStart struct {
	successfulRunscClient
	cancel         context.CancelFunc
	cleanupStarted bool
	cleanupBounded bool
}

func (client *cancelingFilesystemStart) Start(ctx context.Context, _ StartArgs) error {
	client.cancel()
	return ctx.Err()
}

func (client *cancelingFilesystemStart) Delete(ctx context.Context, _ string, _ bool) error {
	client.cleanupStarted = ctx.Err() == nil
	_, client.cleanupBounded = ctx.Deadline()
	return errors.New("injected delete failure")
}

type recordingFilesystemRunsc struct {
	successfulRunscClient
	dir       string
	events    []string
	saveError error
	stopError error
}

func (client *recordingFilesystemRunsc) filesystemCommand(_ context.Context, command string, args ...string) error {
	client.events = append(client.events, command)
	if command != "fscheckpoint" {
		if !slices.Equal(args, []string{"source"}) {
			return fmt.Errorf("%s arguments = %q, want [source]", command, args)
		}
		return nil
	}
	want := []string{"--image-path", client.dir, "--path=/", "--leave-running", "source"}
	if !slices.Equal(args, want) {
		return fmt.Errorf("fscheckpoint arguments = %q, want %q", args, want)
	}
	for _, name := range []string{"fscheckpoint.pb", "multitar.img", "pages_meta.img", "pages.img"} {
		if err := os.WriteFile(filepath.Join(client.dir, name), []byte("saved"), 0600); err != nil {
			return err
		}
	}
	return client.saveError
}

func (client *recordingFilesystemRunsc) Delete(_ context.Context, id string, force bool) error {
	client.events = append(client.events, "delete")
	if id != "source" || !force {
		return fmt.Errorf("delete id = %q, force = %t; want force delete of source", id, force)
	}
	return client.stopError
}
