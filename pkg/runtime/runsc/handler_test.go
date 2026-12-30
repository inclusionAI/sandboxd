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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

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

func TestRunscProbeStripsSidecarEnv(t *testing.T) {
	t.Setenv("GVISOR_SIDECAR_BINARIES_DIR", "/stale/sidecars")
	bin := filepath.Join(t.TempDir(), "runsc")
	script := `#!/bin/sh
if [ -n "${GVISOR_SIDECAR_BINARIES_DIR:-}" ]; then
  echo "unexpected GVISOR_SIDECAR_BINARIES_DIR=$GVISOR_SIDECAR_BINARIES_DIR" >&2
  exit 1
fi
echo --checkpoint-mode filestores-v2
`
	require.NoError(t, os.WriteFile(bin, []byte(script), 0755))
	require.NoError(t, probeRunscFlags(t.Context(), bin, false, false, true, false))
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

func TestNewRunscHandlerRejectsInvalidProtocolEnv(t *testing.T) {
	t.Setenv(runscProtocolEnv, "v99")
	rootDir := filepath.Join(t.TempDir(), "sandboxd", "root")
	cfg := config.Config{RootDir: rootDir}
	cfg.RuntimeConfig.FilestoreDir = filepath.Join(t.TempDir(), "filestore")
	_, err := NewHandler(cfg, "/usr/local/bin/runsc", nil)
	assert.ErrorContains(t, err, "invalid runsc protocol profile")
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

func TestHandlerCheckpointWritesRuntimeManifest(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")
	baseDir := t.TempDir()
	bundleRoot := filepath.Join(baseDir, "containers")
	bundleDir := filepath.Join(bundleRoot, "sbox-manifest")
	assert.NoError(t, os.MkdirAll(bundleDir, 0755))
	assert.NoError(t, os.WriteFile(filepath.Join(bundleDir, "config.json"), []byte(`{}`), 0644))

	binary := filepath.Join(baseDir, "runsc")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'runsc version release-20261222.0-akernel.1\nspec: 1.1.0-rc.1\n'
  exit 0
fi
dir=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--image-path" ]; then
    dir="$2"
    shift 2
    continue
  fi
  shift
done
mkdir -p "$dir"
printf 'checkpoint-bytes' > "$dir/checkpoint.img"
`
	assert.NoError(t, os.WriteFile(binary, []byte(script), 0755))

	checkpointDir := filepath.Join(baseDir, "checkpoint")
	handler := &Handler{
		runsc:       NewClient(binary, filepath.Join(baseDir, "runsc-root")),
		sandboxRoot: bundleRoot,
	}
	assert.NoError(t, handler.Checkpoint(context.Background(), runtimecore.CheckpointConfig{
		ID:        "sbox-manifest",
		Directory: checkpointDir,
	}))

	manifestPath := filepath.Join(checkpointDir, runtimeManifestFileName)
	info, err := os.Stat(manifestPath)
	assert.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	data, err := os.ReadFile(manifestPath)
	assert.NoError(t, err)

	var raw map[string]any
	assert.NoError(t, json.Unmarshal(data, &raw))
	_, hasVersionID := raw["version_id"]
	_, hasArchiveSHA512 := raw["archive_sha512"]
	assert.False(t, hasVersionID, "version_id must be omitted when .gvisor-version is absent")
	assert.False(t, hasArchiveSHA512, "archive_sha512 must be omitted when .gvisor-archive-sha512 is absent")

	var manifest runtimeManifest
	assert.NoError(t, json.Unmarshal(data, &manifest))
	assert.Equal(t, 1, manifest.SchemaVersion)
	assert.Equal(t, "runsc", manifest.Runtime)
	assert.Empty(t, manifest.VersionID)
	assert.Equal(t, "release-20261222.0-akernel.1", manifest.RunscVersion)
	assert.Equal(t, testFileSHA256(t, binary), manifest.RunscSHA256)
	assert.Empty(t, manifest.ArchiveSHA512)
	assert.Equal(t, ProtocolV3, manifest.ProtocolProfile)
	assert.Equal(t, runtime.GOARCH, manifest.Arch)
	_, parseErr := time.Parse(time.RFC3339, manifest.CreatedAt)
	assert.NoError(t, parseErr)
}

func TestHandlerCheckpointWritesRelease11IdentityContract(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")
	baseDir := t.TempDir()
	bundleRoot := filepath.Join(baseDir, "containers")
	bundleDir := filepath.Join(bundleRoot, "sbox-manifest-11")
	assert.NoError(t, os.MkdirAll(bundleDir, 0755))
	assert.NoError(t, os.WriteFile(filepath.Join(bundleDir, "config.json"), []byte(`{}`), 0644))

	binDir := filepath.Join(baseDir, "gvisor-11")
	assert.NoError(t, os.MkdirAll(binDir, 0755))
	binary := filepath.Join(binDir, "runsc")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'runsc version release-20261012.0-akernel.10-1-ga850a1b65ee4\nspec: 1.1.0-rc.1\n'
  exit 0
fi
dir=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--image-path" ]; then
    dir="$2"
    shift 2
    continue
  fi
  shift
done
mkdir -p "$dir"
printf 'checkpoint-bytes' > "$dir/checkpoint.img"
`
	assert.NoError(t, os.WriteFile(binary, []byte(script), 0755))
	archiveDigestUpper := strings.Repeat("E1", 64)
	assert.NoError(t, os.WriteFile(filepath.Join(binDir, gvisorVersionFileName), []byte("release-20261012.0-akernel.11\n"), 0644))
	assert.NoError(t, os.WriteFile(filepath.Join(binDir, gvisorArchiveSHA512FileName), []byte(archiveDigestUpper+"\n"), 0644))

	checkpointDir := filepath.Join(baseDir, "checkpoint")
	handler := &Handler{
		runsc:       NewClient(binary, filepath.Join(baseDir, "runsc-root")),
		sandboxRoot: bundleRoot,
	}
	assert.NoError(t, handler.Checkpoint(context.Background(), runtimecore.CheckpointConfig{
		ID:        "sbox-manifest-11",
		Directory: checkpointDir,
	}))

	data, err := os.ReadFile(filepath.Join(checkpointDir, runtimeManifestFileName))
	assert.NoError(t, err)
	var manifest runtimeManifest
	assert.NoError(t, json.Unmarshal(data, &manifest))
	assert.Equal(t, 1, manifest.SchemaVersion)
	assert.Equal(t, "runsc", manifest.Runtime)
	assert.Equal(t, "release-20261012.0-akernel.11", manifest.VersionID)
	assert.Equal(t, "release-20261012.0-akernel.10-1-ga850a1b65ee4", manifest.RunscVersion)
	assert.Equal(t, testFileSHA256(t, binary), manifest.RunscSHA256)
	assert.Equal(t, strings.ToLower(archiveDigestUpper), manifest.ArchiveSHA512)
	assert.Equal(t, ProtocolV1, manifest.ProtocolProfile)
	assert.Equal(t, runtime.GOARCH, manifest.Arch)
	_, parseErr := time.Parse(time.RFC3339, manifest.CreatedAt)
	assert.NoError(t, parseErr)
}

func TestWriteRuntimeManifestUsesExplicitClient(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")
	baseDir := t.TempDir()

	dirA := filepath.Join(baseDir, "bin-a")
	dirB := filepath.Join(baseDir, "bin-b")
	assert.NoError(t, os.MkdirAll(dirA, 0755))
	assert.NoError(t, os.MkdirAll(dirB, 0755))

	binA := filepath.Join(dirA, "runsc")
	binB := filepath.Join(dirB, "runsc")
	assert.NoError(t, os.WriteFile(binA, []byte("#!/bin/sh\nprintf 'runsc version release-20261012.0-akernel.10-1-ga850a1b65ee4\\n'\n"), 0755))
	assert.NoError(t, os.WriteFile(binB, []byte("#!/bin/sh\nprintf 'runsc version release-20261222.0-akernel.1\\n'\n"), 0755))
	assert.NoError(t, os.WriteFile(filepath.Join(dirA, gvisorVersionFileName), []byte("release-20261012.0-akernel.11\n"), 0644))
	assert.NoError(t, os.WriteFile(filepath.Join(dirB, gvisorVersionFileName), []byte("release-20261222.0-akernel.1\n"), 0644))
	digestB := strings.Repeat("7f", 64)
	assert.NoError(t, os.WriteFile(filepath.Join(dirB, gvisorArchiveSHA512FileName), []byte(digestB+"\n"), 0644))

	clientA := NewClient(binA, filepath.Join(baseDir, "root-a"))
	clientB := NewClient(binB, filepath.Join(baseDir, "root-b"))
	handler := &Handler{
		runsc:       clientA,
		sandboxRoot: filepath.Join(baseDir, "containers"),
	}

	checkpointDir := filepath.Join(baseDir, "checkpoint")
	assert.NoError(t, os.MkdirAll(checkpointDir, 0700))
	assert.NoError(t, handler.writeRuntimeManifest(context.Background(), clientB, checkpointDir))

	data, err := os.ReadFile(filepath.Join(checkpointDir, runtimeManifestFileName))
	assert.NoError(t, err)
	var manifest runtimeManifest
	assert.NoError(t, json.Unmarshal(data, &manifest))
	assert.Equal(t, "release-20261222.0-akernel.1", manifest.VersionID)
	assert.Equal(t, "release-20261222.0-akernel.1", manifest.RunscVersion)
	assert.Equal(t, testFileSHA256(t, binB), manifest.RunscSHA256)
	assert.Equal(t, digestB, manifest.ArchiveSHA512)
	assert.Equal(t, ProtocolV3, manifest.ProtocolProfile)
}

func TestHandlerCheckpointManifestWriteFailurePreservesCheckpoint(t *testing.T) {
	baseDir := t.TempDir()
	bundleRoot := filepath.Join(baseDir, "containers")
	bundleDir := filepath.Join(bundleRoot, "sbox-manifest-err")
	assert.NoError(t, os.MkdirAll(bundleDir, 0755))
	assert.NoError(t, os.WriteFile(filepath.Join(bundleDir, "config.json"), []byte(`{}`), 0644))

	checkpointDir := filepath.Join(baseDir, "checkpoint")
	assert.NoError(t, os.MkdirAll(filepath.Join(checkpointDir, runtimeManifestFileName, "blocker"), 0755))
	imagePath := filepath.Join(checkpointDir, checkpointImageName)
	assert.NoError(t, os.WriteFile(imagePath, []byte("saved-checkpoint"), 0600))

	handler := &Handler{
		runsc:       successfulRunscClient{},
		sandboxRoot: bundleRoot,
	}
	err := handler.Checkpoint(context.Background(), runtimecore.CheckpointConfig{
		ID:        "sbox-manifest-err",
		Directory: checkpointDir,
	})
	assert.NoError(t, err)

	// Existing checkpoint artifact must remain intact and no temp file left behind.
	img, readErr := os.ReadFile(imagePath)
	assert.NoError(t, readErr)
	assert.Equal(t, "saved-checkpoint", string(img))
	matches, globErr := filepath.Glob(filepath.Join(checkpointDir, "."+runtimeManifestFileName+".tmp-*"))
	assert.NoError(t, globErr)
	assert.Empty(t, matches)
}

func TestHandlerCheckpointAutomaticWritesRuntimeManifestAndPassesLayoutCheck(t *testing.T) {
	t.Setenv(runscProtocolEnv, "")
	baseDir := t.TempDir()
	bundleRoot := filepath.Join(baseDir, "containers")
	bundleDir := filepath.Join(bundleRoot, "sbox-auto-manifest")
	require.NoError(t, os.MkdirAll(bundleDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(bundleDir, "config.json"), []byte(`{}`), 0644))

	binDir := filepath.Join(baseDir, "gvisor-13")
	require.NoError(t, os.MkdirAll(binDir, 0755))
	binary := filepath.Join(binDir, "runsc")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'runsc version release-20261012.0-akernel.13\nspec: 1.1.0-rc.1\n'
  exit 0
fi
dir=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--image-path" ]; then
    dir="$2"
    shift 2
    continue
  fi
  shift
done
mkdir -p "$dir/runsc"
printf '{"version":2,"generation":"g1","pages_bytes":5,"filestores":[]}' > "$dir/runsc/manifest.json"
printf 'state' > "$dir/runsc/checkpoint.img"
printf 'meta' > "$dir/runsc/pages_meta.img"
printf 'pages' > "$dir/runsc/pages.img"
`
	require.NoError(t, os.WriteFile(binary, []byte(script), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, gvisorVersionFileName), []byte("release-20261012.0-akernel.13\n"), 0644))

	checkpointDir := filepath.Join(baseDir, "checkpoint")
	require.NoError(t, os.MkdirAll(checkpointDir, 0700))
	client := NewClientWithOptions(binary, filepath.Join(baseDir, "runsc-root"), Options{
		AutomaticCheckpoints: true,
	})
	handler := &Handler{
		runsc:       client,
		sandboxRoot: bundleRoot,
	}
	require.NoError(t, handler.Checkpoint(context.Background(), runtimecore.CheckpointConfig{
		ID:        "sbox-auto-manifest",
		Directory: checkpointDir,
	}))

	manifestPath := filepath.Join(checkpointDir, runtimeManifestFileName)
	info, err := os.Stat(manifestPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	data, err := os.ReadFile(manifestPath)
	require.NoError(t, err)

	var manifest runtimeManifest
	require.NoError(t, json.Unmarshal(data, &manifest))
	assert.Equal(t, 1, manifest.SchemaVersion)
	assert.Equal(t, "runsc", manifest.Runtime)
	assert.Equal(t, "release-20261012.0-akernel.13", manifest.VersionID)
	assert.Equal(t, "release-20261012.0-akernel.13", manifest.RunscVersion)
	assert.Equal(t, testFileSHA256(t, binary), manifest.RunscSHA256)
	assert.Equal(t, ProtocolV1, manifest.ProtocolProfile)

	// runtime-manifest.json must coexist cleanly with #134 layout validation and automatic image loading.
	require.NoError(t, rejectIncomplete(checkpointDir))
	img, err := openAutomaticImage(filepath.Join(checkpointDir, checkpointImageName), false)
	require.NoError(t, err)
	img.close()
}
