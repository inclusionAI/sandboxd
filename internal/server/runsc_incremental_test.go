// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	api "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/runsc"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == runsc.RestoreObserverCommand {
		if err := runsc.ObserveRestoreCreate(os.Args[2:], os.NewFile(3, "ready"), os.NewFile(4, "exit")); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestUnknownRunscOption(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"retired-tracking", "[plugin.runtime.runsc]\nmemory_dirty_tracking=true", "memory_dirty_tracking"},
		{"lowercase-unknown", "[plugin.runtime.runsc]\nunknown_storage_key=true", "unknown_storage_key"},
		{"uppercase-unknown", "[plugin.runtime.RUNSC]\nunknown_storage_key=true", "unknown_storage_key"},
		{"titlecase-unknown", "[plugin.runtime.Runsc]\nunknown_storage_key=true", "unknown_storage_key"},
		{"allcaps-path-unknown", "[PLUGIN.RUNTIME.RUNSC]\nunknown_storage_key=true", "unknown_storage_key"},
		{"duplicate-case-tables", "[plugin.runtime.runsc]\nplatform=\"systrap\"\n[plugin.runtime.RUNSC]\ncheckpoint_mode=\"full\"", "duplicate runsc configuration tables"},
		{"duplicate-option", "[plugin.runtime.runsc]\nplatform=\"systrap\"\nPlatform=\"kvm\"", "duplicate option"},
		{"unknown-empty-subtable", "[plugin.runtime.runsc]\nplatform=\"systrap\"\n[plugin.runtime.runsc.unknown_section]", "unexpected sub-table"},
		{"unknown-array-subtable", "[plugin.runtime.runsc]\nplatform=\"systrap\"\n[[plugin.runtime.runsc.unknown_items]]\nk=1", "unexpected sub-table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg config.Config
			require.ErrorContains(t, decodeNodeConfig([]byte(tc.raw), &cfg), tc.want)
		})
	}
	var cfg config.Config
	require.NoError(t, decodeNodeConfig([]byte(`
[plugin.runtime.runsc]
platform = "systrap"
checkpoint_mode = "incremental"
lazy_demand_only = true
restore_map_unit = 4096
restore_concurrency = 4
checkpoint_direct_io = false
background_restore = false
checkpoint_rw_root = "/rw"
checkpoint_ro_root = "/ro"
extra_args = []
`), &cfg))
	require.Equal(t, "incremental", cfg.RuntimeConfig.Runsc.CheckpointMode)
	require.Empty(t, cfg.RuntimeConfig.Runsc.ExtraArgs)
	require.NotNil(t, cfg.RuntimeConfig.Runsc.ExtraArgs)
	require.NoError(t, decodeNodeConfig([]byte("[Plugin.RuNtime.RunSC]\nCheckPoint_Mode=\"full\""), &cfg))
	require.Equal(t, "full", cfg.RuntimeConfig.Runsc.CheckpointMode)
}

// Run in private network and mount namespaces. A tiny tmpfs fails publication after capture.
func TestRunscPublication(t *testing.T) {
	bin := os.Getenv("INCREMENTAL_RUNSC")
	if bin == "" {
		t.Skip("requires instrumented runtime environment")
	}
	base, err := os.MkdirTemp(os.Getenv("INCREMENTAL_XFS"), "pub-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(base)) })
	const id = "sbox-probe"
	guest := filepath.Join(base, "guest")
	for _, name := range []string{"proc", "dev/pts", "dev/shm", "dev/mqueue", "sys", "sys/fs/cgroup", "tmp", "var/lib/akernel-image-snapshots"} {
		require.NoError(t, os.MkdirAll(filepath.Join(guest, name), 0755))
	}
	run := func(name string, args ...string) string {
		b, err := exec.Command(name, args...).CombinedOutput()
		require.NoError(t, err, string(b))
		return strings.TrimSpace(string(b))
	}
	run("cc", "-static", "-O2", "-o", filepath.Join(guest, "probe"), "testdata/publication.c")
	for _, scenario := range []string{"full", "publish", "lost-exit", "restart", "readonly", "chain", "parent", "retained", "layers", "retained-layers"} {
		t.Run(scenario, func(t *testing.T) {
			if scenario == "full" {
				t.Setenv("TEST_RUNSC_FULL", "1")
			}
			if scenario == "lost-exit" {
				// Fail the CLI only after the real stopping command has
				// published the image and removed its recovery intent.
				wrapper := filepath.Join(base, "fail-after-checkpoint")
				require.NoError(t, os.WriteFile(wrapper, []byte(`#!/bin/sh
case " $* " in
  *" checkpoint "*) "$REAL_RUNSC" "$@" && exit 42; exit 1 ;;
  *) exec "$REAL_RUNSC" "$@" ;;
esac
`), 0700))
				t.Setenv("REAL_RUNSC", bin)
				t.Setenv("INCREMENTAL_RUNSC", wrapper)
			}
			ctx := context.Background()
			rw, ro := "", ""
			output, err := os.MkdirTemp(base, "public-")
			require.NoError(t, err)
			defer os.RemoveAll(output)
			if strings.HasPrefix(scenario, "retained") {
				if os.Getenv("INCREMENTAL_RW") == "" || os.Getenv("INCREMENTAL_RO") == "" {
					t.Skip("requires independent writable and read-only clients")
				}
				rw, err = os.MkdirTemp(os.Getenv("INCREMENTAL_RW"), "pub-")
				require.NoError(t, err)
				defer os.RemoveAll(rw)
				ro = filepath.Join(os.Getenv("INCREMENTAL_RO"), filepath.Base(rw))
				require.NoError(t, os.WriteFile(filepath.Join(rw, "store-scope"), []byte(uuid.NewString()), 0600))
				output = filepath.Join(rw, "artifacts")
				require.NoError(t, os.Mkdir(output, 0700))
				ctx = metadata.AppendToOutgoingContext(ctx, "x-checkpoint-retention", "execution-v2")
			}
			client := func(role, origin string) (api.SandboxServiceClient, func(string) string, func(string) string) {
				root := filepath.Join(base, scenario, role)
				// runsc leaves a shared namespace mount for the lifetime of its root.
				// The fixture owns the root across service restarts and retires it last.
				t.Cleanup(func() {
					err := syscall.Unmount(filepath.Join(root, "runsc", "null-netns"), 0)
					if err != syscall.EINVAL && !os.IsNotExist(err) {
						require.NoError(t, err)
					}
				})
				s, h := publicationService(t, root, rw, ro)
				restart := func(name string) string {
					s.sandboxManager.Stop()
					dst := filepath.Join(output, name)
					exe, err := os.Executable()
					require.NoError(t, err)
					cmd := exec.Command(exe, "-test.v", "-test.run=^TestRunscRecoveryProcess$")
					cmd.Env = append(os.Environ(), "RECOVER_ROOT="+root, "RECOVER_DIR="+dst, "RECOVER_RW="+rw, "RECOVER_RO="+ro)
					out, err := cmd.CombinedOutput()
					t.Logf("restarted server process %v\n%s", cmd.ProcessState, out)
					require.NoError(t, err)
					return dst
				}
				tap := "pub" + role
				run("ip", "tuntap", "add", "mode", "tap", tap)
				t.Cleanup(func() { run("ip", "link", "del", tap) })
				run("ip", "link", "set", tap, "up")
				iface, err := net.InterfaceByName(tap)
				require.NoError(t, err)
				start := svc.StartConfig{ID: id, Rootfs: guest, DisableCgroup: true, Cwd: "/", Command: []string{"/probe"}, WritableLayerLimitBytes: 128 << 20, Stderr: filepath.Join(root, "err"), Network: &networkmanager.NetResource{Interface: iface, Ip: net.IPv4(10, 0, 0, 2), Gateway: net.IPv4(10, 0, 0, 1), Mask: net.CIDRMask(24, 32)}, CheckpointDir: origin}
				if scenario == "layers" || strings.HasPrefix(scenario, "retained") {
					req := &api.StartRequest{WritableLayerLimitBytes: start.WritableLayerLimitBytes}
					extra := map[string]json.RawMessage{"dind": []byte("true"), "dockerStorageMB": []byte("64")}
					require.NoError(t, applyDinDStorage(req, extra, &dindLayout{}))
					start.ExtraConfig = req.ExtraConfig
				}
				if scenario == "readonly" {
					start.RootfsReadonly = true
					start.WritableLayerLimitBytes = 0
					start.Envs = []*api.KeyValue{{Key: "READONLY_ROOTFS", Value: "1"}}
				}
				if origin == "" {
					err = h.Start(ctx, start)
				} else {
					err = h.Restore(ctx, start)
				}
				stderr, _ := os.ReadFile(start.Stderr)
				require.NoError(t, err, string(stderr))
				t.Cleanup(func() {
					if e := h.Delete(ctx, id); e != nil {
						t.Log(e)
					}
				})
				require.NoError(t, s.sandboxManager.StoreMetadata(id, &api.SandboxMetadata{ID: id, RuntimeHandler: "runsc"}))
				waitCtx, cancelWait := context.WithCancel(ctx)
				t.Cleanup(cancelWait)
				go func(runtime *runsc.Handler) { _, _ = runtime.Wait(waitCtx, id) }(h)
				pending, err := h.CheckpointPending(id)
				require.NoError(t, err)
				require.False(t, pending)
				probe := func(command string) string {
					var out []byte
					for range 40 {
						out, err = exec.Command(bin, "--root", filepath.Join(root, "runsc"), "--ignore-cgroups", "--platform=systrap", "exec", id, "/probe", command).CombinedOutput()
						if err == nil {
							break
						}
						time.Sleep(100 * time.Millisecond)
					}
					require.NoError(t, err, string(out))
					return strings.TrimSpace(string(out))
				}
				return publicationRPC(t, s, root), probe, restart
			}
			checkpoint := func(s api.SandboxServiceClient, name string, live bool) string {
				dst := filepath.Join(output, name)
				_, err := s.Checkpoint(ctx, &api.CheckpointRequest{ID: id, CheckpointDir: dst, TimeoutSeconds: 90, LeaveRunning: live})
				require.NoError(t, err)
				return dst
			}
			s, probe, restart := client("a", "")
			want := probe("?")
			reserve := func() string {
				name := uuid.NewString()
				require.NoError(t, os.Mkdir(filepath.Join(output, name), 0700))
				return name
			}
			var saved string
			var retire []string
			switch scenario {
			case "lost-exit":
				saved = filepath.Join(output, reserve())
				_, err = s.Checkpoint(ctx, &api.CheckpointRequest{ID: id, CheckpointDir: saved, TimeoutSeconds: 90})
				require.ErrorContains(t, err, "CHECKPOINT_OUTPUT_UNCERTAIN")
				require.ErrorContains(t, err, "exit status 42")
			case "layers", "retained-layers":
				g0 := checkpoint(s, reserve(), true)
				verifyLayerCapture(t, g0, 0, 3)
				child, write, _ := client("b", g0)
				other, sibling, _ := client("d", g0)
				if rw == "" {
					// The local filesystem preserves unlinked open files. A shared
					// store keeps the generation until both readers have exited.
					require.NoError(t, os.RemoveAll(g0))
				}
				require.Equal(t, want, write("?"))
				initial := want
				peer := sibling("1")
				require.NotEqual(t, initial, peer)
				require.Equal(t, initial, write("?"))
				for i, change := range []string{"r", "d"} {
					next := write(change)
					require.NotEqual(t, want, next)
					want = next
					saved = checkpoint(child, reserve(), true)
					verifyLayerCapture(t, saved, i+1, 1<<i)
					require.Equal(t, want, write("?"))
					require.Equal(t, peer, sibling("?"))
					require.Equal(t, initial, probe("?"))
					if i == 0 {
						retire = append(retire, saved)
					}
				}
				for _, running := range []api.SandboxServiceClient{other, child} {
					_, err := running.Delete(ctx, &api.DeleteRequest{ID: id})
					require.NoError(t, err)
				}
				retire = append(retire, g0)
			case "retained":
				g0 := checkpoint(s, reserve(), true)
				child, write, recoverChild := client("b", g0)
				require.Equal(t, want, write("?"))
				childValue := write("1")
				require.Equal(t, want, probe("?"))
				g1 := checkpoint(child, reserve(), true)
				verifyLayerCapture(t, g1, 1, 3)
				want = write("2")
				require.NotEqual(t, childValue, want)
				name := reserve()
				dest := filepath.Join(output, name)
				_, err := child.Checkpoint(ctx, &api.CheckpointRequest{ID: id, CheckpointDir: dest, TimeoutSeconds: 90})
				require.ErrorContains(t, err, "CHECKPOINT_RETRY_RESERVED")
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				t.Logf("outer sync failure kept the reserved slot: %v", err)
				_, err = child.Delete(ctx, &api.DeleteRequest{ID: id})
				require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
				_, err = child.Checkpoint(ctx, &api.CheckpointRequest{ID: id, CheckpointDir: filepath.Join(output, reserve()), TimeoutSeconds: 90})
				require.ErrorContains(t, err, "original reserved checkpoint")
				marker := filepath.Join(dest, "checkpoint-dependencies.json")
				before, err := os.Stat(marker)
				require.NoError(t, err)
				require.NoError(t, os.Remove(filepath.Join(dest, "invalid-sync-entry")))
				saved = recoverChild(name)
				after, err := os.Stat(marker)
				require.NoError(t, err)
				require.True(t, os.SameFile(before, after))
				t.Log("retry preserved the original marker, retiring both parent generations")
				verifyLayerCapture(t, saved, 2, 3)
				retire = append(retire, g0, g1)
			case "full":
				saved = checkpoint(s, "full", false)
				require.FileExists(t, filepath.Join(saved, "checkpoint.img"))
				require.NoDirExists(t, filepath.Join(saved, "runsc"))
			case "chain":
				checkpoint(s, "G0", true)
				want = probe("1")
				g1 := checkpoint(s, "G1", true)
				s, probe, restart = client("b", g1)
				require.NoError(t, os.RemoveAll(g1))
				require.NoDirExists(t, g1)
				t.Log("removed public G1 before reading restored guest pages")
				require.Equal(t, want, probe("?"))
				saved = restart("G2")
			case "readonly":
				saved = checkpoint(s, "readonly", false)
				require.NoDirExists(t, filepath.Join(saved, "filestores"))
				t.Log("readonly full-mode checkpoint saved", saved)
			default:
				full := filepath.Join(output, "full")
				require.NoError(t, os.Mkdir(full, 0700))
				run("mount", "-t", "tmpfs", "-o", "size=128k", "tmpfs", full)
				defer syscall.Unmount(full, 0)
				if scenario == "parent" {
					prior := checkpoint(s, "prior", true)
					want = probe("1")
					require.NoError(t, os.RemoveAll(prior))
				}
				_, err = s.Checkpoint(ctx, &api.CheckpointRequest{ID: id, CheckpointDir: filepath.Join(full, "bad"), TimeoutSeconds: 90})
				require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
				require.NoDirExists(t, filepath.Join(full, "bad", "runsc"))
				if scenario == "restart" {
					saved = restart("retry")
					break
				}
				_, err = s.Delete(ctx, &api.DeleteRequest{ID: id})
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
				t.Logf("delete: %v", err)
				saved = checkpoint(s, "retry", false)
			}
			if scenario != "restart" && scenario != "chain" {
				_, err = s.Delete(ctx, &api.DeleteRequest{ID: id})
				require.NoError(t, err)
			}
			for _, old := range retire {
				require.NoError(t, os.RemoveAll(old))
				require.NoDirExists(t, old)
			}
			_, read, _ := client("c", saved)
			got := read("?")
			require.Equal(t, want, got)
			t.Logf("%s restored %s", scenario, got)
		})
	}
}

func verifyLayerCapture(t *testing.T, dir string, generation, changed int) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "runsc", "manifest.json"))
	require.NoError(t, err)
	var m struct {
		Version    int
		Filestores []struct {
			ResourcePath       string `json:"resource_path"`
			Written, Inherited int64
		}
	}
	require.NoError(t, json.Unmarshal(b, &m))
	require.Equal(t, 2, m.Version)
	require.Len(t, m.Filestores, 2)
	for i, layer := range m.Filestores {
		require.Equal(t, []string{"/", "/var/lib/akernel-image-snapshots"}[i], layer.ResourcePath)
		t.Logf("G%d %s written=%d inherited=%d", generation, layer.ResourcePath, layer.Written, layer.Inherited)
		if changed&(1<<i) != 0 {
			require.GreaterOrEqual(t, layer.Written, int64(4096))
		}
		if generation > 0 {
			require.GreaterOrEqual(t, layer.Inherited, int64(4096))
		}
	}
}

func publicationRPC(t *testing.T, s *sandboxService, root string) api.SandboxServiceClient {
	t.Helper()
	socket := filepath.Join(root, "checkpoint.sock")
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	api.RegisterSandboxServiceServer(server, s)
	go server.Serve(l)
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return api.NewSandboxServiceClient(conn)
}

// Reject an otherwise complete image at the outer synchronization barrier.
type failStoppedSync struct{ *runsc.Handler }

func (h failStoppedSync) Checkpoint(ctx context.Context, cfg svc.CheckpointConfig) error {
	if err := h.Handler.Checkpoint(ctx, cfg); err != nil || cfg.LeaveRunning {
		return err
	}
	return os.Symlink("missing", filepath.Join(cfg.Directory, "invalid-sync-entry"))
}

func publicationService(t *testing.T, root, rw, ro string) (*sandboxService, *runsc.Handler) {
	t.Helper()
	bin := os.Getenv("INCREMENTAL_RUNSC")
	fs := filepath.Join(root, "cache")
	require.NoError(t, os.MkdirAll(fs, 0700))
	cfg := config.Config{RootDir: root}
	cfg.DisableCgroup = true
	cfg.RuntimeConfig.FilestoreDir = fs
	cfg.RuntimeConfig.Runsc = config.RunscConfig{CheckpointMode: "incremental", Platform: "systrap", CheckpointRWRoot: rw, CheckpointRORoot: ro, LazyDemandOnly: true}
	if os.Getenv("TEST_RUNSC_FULL") == "1" {
		cfg.RuntimeConfig.Runsc = config.RunscConfig{Platform: "systrap"}
	}
	loader, err := svc.NewBundleLoader("", filepath.Join(root, "containers"))
	require.NoError(t, err)
	h, err := runsc.NewHandler(cfg, bin, loader)
	require.NoError(t, err)
	var runtime svc.Handler = h
	if rw != "" && os.Getenv("RECOVER_ROOT") == "" {
		runtime = failStoppedSync{h}
	}
	s := newTestService(t, map[string]svc.Handler{"runsc": runtime})
	s.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = true
	s.sandboxManager.Stop()
	m, err := sandbox.NewManager(root, s.serviceHandler, make(chan bool, 10), nil, 10)
	require.NoError(t, err)
	s.sandboxManager = m
	t.Cleanup(m.Stop)
	return s, h
}

// A fresh process cannot reuse the old manager, wait socket or descriptors.
func TestRunscRecoveryProcess(t *testing.T) {
	root := os.Getenv("RECOVER_ROOT")
	if root == "" {
		t.Skip("only invoked by the publication test")
	}
	ctx := context.Background()
	t.Logf("recovering pid=%d", os.Getpid())
	const id = "sbox-probe"
	service, h := publicationService(t, root, os.Getenv("RECOVER_RW"), os.Getenv("RECOVER_RO"))
	s := publicationRPC(t, service, t.TempDir())
	pending, err := h.CheckpointPending(id)
	require.NoError(t, err)
	dst := os.Getenv("RECOVER_DIR")
	retained := os.Getenv("RECOVER_RW") != ""
	if retained {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-checkpoint-retention", "execution-v2")
	}
	require.Equal(t, retained || filepath.Base(dst) == "retry", pending)
	if pending {
		_, err = s.Delete(ctx, &api.DeleteRequest{ID: id})
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
		require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
		t.Log(err)
	}
	_, err = s.Checkpoint(ctx, &api.CheckpointRequest{ID: id, CheckpointDir: dst, TimeoutSeconds: 90})
	require.NoError(t, err)
	_, err = s.Delete(ctx, &api.DeleteRequest{ID: id})
	require.NoError(t, err)
}

func TestRunscPreflight(t *testing.T) {
	bin, old := os.Getenv("INCREMENTAL_RUNSC"), os.Getenv("INCREMENTAL_OLD_RUNSC")
	if bin == "" || old == "" {
		t.Skip("requires two runtime builds")
	}
	cfg := config.Config{RootDir: t.TempDir()}
	cfg.RuntimeConfig.Runsc.CheckpointMode = "incremental"
	cfg.RuntimeConfig.Runsc.Platform = "systrap"
	cfg.RuntimeConfig.FilestoreDir = os.Getenv("INCREMENTAL_XFS")
	check := func(bin, want string) {
		t.Helper()
		_, err := runsc.NewHandler(cfg, bin, nil)
		require.ErrorContains(t, err, want)
		t.Log(err)
	}
	check(old, "lacks required")
	cfg.RuntimeConfig.Runsc.Platform = "kvm"
	check(bin, "require systrap")
	cfg.RuntimeConfig.Runsc.Platform = "systrap"
	cfg.RuntimeConfig.Runsc.CheckpointMode = "reflink"
	check(bin, "full or incremental")
}

func TestLocalIncrementalStopOutput(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		pending, keep bool
	}{
		{"success", "exit 0", false, true},
		{"lost-reply", "exit 42", false, true},
		{"timeout", "exec sleep 30", false, true},
		{"pending", "exit 42", true, true},
		{"before-publish", "exit 42", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			bin := filepath.Join(root, "runsc")
			script := `#!/bin/sh
set -eu
while [ "$1" != "--image-path" ]; do shift; done
printf hosts > "$2/hosts"
`
			if tc.name != "before-publish" {
				script += "mkdir \"$2/runsc\" && printf saved > \"$2/runsc/checkpoint.img\"\n"
			}
			require.NoError(t, os.WriteFile(bin, []byte(script+tc.command), 0700))
			const id = "sbox-local"
			client := runsc.NewClient(bin, root)
			client.Options.AutomaticCheckpoints = true
			h := &pendingOrphanTestHandler{checkpointTestHandler: newCheckpointTestHandler(), orphanID: id}
			h.checkpointFn = func(ctx context.Context, cfg svc.CheckpointConfig) error {
				h.pending.Store(tc.pending)
				return client.Checkpoint(ctx, cfg.ID, cfg.Directory, false, cfg.LeaveRunning)
			}
			s := newTestService(t, map[string]svc.Handler{"runsc": h})
			storeRunningSandbox(t, s, id, "runsc")
			dir := filepath.Join(root, "saved")
			_, err := s.Checkpoint(t.Context(), &api.CheckpointRequest{ID: id, CheckpointDir: dir, TimeoutSeconds: 1})
			switch tc.name {
			case "success":
				require.NoError(t, err)
			case "pending":
				require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
			case "timeout":
				require.Equal(t, codes.DeadlineExceeded, status.Code(err))
			case "lost-reply":
				require.ErrorContains(t, err, "CHECKPOINT_OUTPUT_UNCERTAIN")
			default:
				require.Error(t, err)
			}
			require.Len(t, h.checkpoints, 1)
			if !tc.keep {
				require.NoDirExists(t, dir)
				return
			}
			require.FileExists(t, filepath.Join(dir, "hosts"))
			data, err := os.ReadFile(filepath.Join(dir, "runsc", "checkpoint.img"))
			require.NoError(t, err)
			require.Equal(t, "saved", string(data))
		})
	}
}

func TestStoppedCheckpointInheritedOutputPipe(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "runsc")
	script := `#!/bin/sh
set -eu
while [ "$1" != "--image-path" ]; do shift; done
printf sealed > "$2/checkpoint.img"
sleep 2 &
exit 0
`
	require.NoError(t, os.WriteFile(bin, []byte(script), 0700))
	client := runsc.NewClient(bin, root)
	handler := newCheckpointTestHandler()
	handler.checkpointFn = func(ctx context.Context, cfg svc.CheckpointConfig) error {
		return client.Checkpoint(ctx, cfg.ID, cfg.Directory, cfg.Compress, cfg.LeaveRunning)
	}
	s := newTestService(t, map[string]svc.Handler{"runsc": handler})
	s.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = true
	const id = "sbox-drain"
	storeRunningSandbox(t, s, id, "runsc")
	dir := filepath.Join(root, "saved")
	_, err := s.Checkpoint(t.Context(), &api.CheckpointRequest{ID: id, CheckpointDir: dir, TimeoutSeconds: 5})
	require.NoError(t, err)
	b, err := os.ReadFile(filepath.Join(dir, "checkpoint.img"))
	require.NoError(t, err)
	require.Equal(t, "sealed", string(b))
}

type rejectOwnerHandler struct{ *retainedStopTestHandler }

func (*rejectOwnerHandler) ValidateCaptureOwner(context.Context, string, string, bool) (bool, error) {
	return false, os.ErrPermission
}

func TestCheckpointPreflightTrailer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		code     codes.Code
		rejected bool
	}{
		{"owner", codes.InvalidArgument, true},
		{"nonempty", codes.FailedPrecondition, true},
		{"stopping", codes.InvalidArgument, false},
		{"pending", codes.FailedPrecondition, false},
		{"started", codes.InvalidArgument, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dst := filepath.Join(root, "image")
			h := &retainedStopTestHandler{checkpointTestHandler: newCheckpointTestHandler(), pending: tc.name == "pending"}
			var handler svc.Handler = h
			switch tc.name {
			case "owner", "stopping":
				handler = &rejectOwnerHandler{h}
			case "nonempty":
				require.NoError(t, os.Mkdir(dst, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(dst, "prior"), []byte("retained"), 0600))
			case "started":
				h.checkpointFn = func(context.Context, svc.CheckpointConfig) error { return errord.ErrInvalidArgument }
			}
			service := newTestService(t, map[string]svc.Handler{"runsc": handler})
			const id = "sbox-trailer"
			storeRunningSandbox(t, service, id, "runsc")
			var trailer metadata.MD
			_, err := publicationRPC(t, service, root).Checkpoint(t.Context(), &api.CheckpointRequest{
				ID: id, CheckpointDir: dst, LeaveRunning: tc.name != "stopping", TimeoutSeconds: 5,
			}, grpc.Trailer(&trailer))
			require.Equal(t, tc.code, status.Code(err), "%v", err)
			if tc.rejected {
				require.Equal(t, []string{"not-started-v1"}, trailer.Get("x-checkpoint-outcome"))
			} else {
				require.Empty(t, trailer.Get("x-checkpoint-outcome"))
			}
			require.Equal(t, tc.name == "started", len(h.checkpoints) == 1)
		})
	}
}
