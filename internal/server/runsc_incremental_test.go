// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	api "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/runsc"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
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
memory_dirty_tracking = true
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

// Use a private network namespace and disposable XFS. The optional fault
// wrapper interrupts only the host publisher, never guest capture.
func TestRunscPublication(t *testing.T) {
	bin := os.Getenv("INCREMENTAL_RUNSC")
	if bin == "" {
		t.Skip("requires instrumented runtime environment")
	}
	ctx := context.Background()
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
	for _, scenario := range []string{"resume", "publish", "restart", "dind", "readonly", "chain", "parent"} {
		t.Run(scenario, func(t *testing.T) {
			shared := base
			rw, ro := "", ""
			if scenario == "chain" || scenario == "parent" {
				rw, ro = os.Getenv("INCREMENTAL_RW"), os.Getenv("INCREMENTAL_RO")
				if rw == "" {
					t.Skip("requires separate checkpoint mounts")
				}
				shared = rw
			}
			output, err := os.MkdirTemp(shared, "public-")
			require.NoError(t, err)
			defer os.RemoveAll(output)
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
				if scenario == "readonly" {
					start.RootfsReadonly = true
					start.WritableLayerLimitBytes = 0
					start.Envs = []*api.KeyValue{{Key: "READONLY_ROOTFS", Value: "1"}}
				}
				if scenario == "dind" {
					start.ExtraConfig = `{"fileBackedTmpfsMounts":[{"target":"/var/lib/akernel-image-snapshots","sizeMB":32}]}`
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
				inc, _, err := h.CheckpointState(id)
				require.NoError(t, err)
				require.Equal(t, scenario != "dind" && scenario != "readonly", inc)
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
			var saved string
			switch scenario {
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
			case "dind":
				saved = checkpoint(s, "multi", false)
				files, err := filepath.Glob(filepath.Join(saved, "filestores", "filestore-*"))
				require.NoError(t, err)
				require.Len(t, files, 2)
				t.Log("managed filestores", files)
			case "readonly":
				saved = checkpoint(s, "readonly", false)
				require.NoDirExists(t, filepath.Join(saved, "filestores"))
				t.Log("readonly full-mode checkpoint saved", saved)
			default:
				bad := filepath.Join(output, "bad")
				t.Setenv("PUBLICATION_FAULT", scenario)
				var prior string
				if scenario == "parent" {
					prior = checkpoint(s, "prior", true)
					want = probe("1")
					t.Setenv("PUBLICATION_FAULT", "publish")
				}
				t.Setenv("PUBLICATION_TARGET", bad)
				_, err = s.Checkpoint(ctx, &api.CheckpointRequest{ID: id, CheckpointDir: bad, TimeoutSeconds: 90})
				require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
				t.Logf("capture: %v", err)
				t.Setenv("PUBLICATION_FAULT", "")
				state := filepath.Join(base, scenario, "a", "cache", ".generations", "*")
				markers := map[string]int{"pending.json": 1, "images-*/checkpoint.resume-publish.tmp": 0, "frozen-*/filestores.json": 1}
				if scenario == "resume" {
					markers["images-*/checkpoint.resume-publish.tmp"] = 1
					markers["frozen-*/filestores.json"] = 0
				}
				var link string
				if prior != "" {
					markers["frozen-*/filestores.json"]++
					pins, err := filepath.Glob(filepath.Join(state, "pin"))
					require.NoError(t, err)
					require.Len(t, pins, 1)
					path, err := os.ReadFile(pins[0])
					require.NoError(t, err)
					link = filepath.Join(string(path), "stopping-parent-pages.img")
					require.FileExists(t, link)
					require.NoError(t, os.RemoveAll(prior))
					t.Log("deleted public parent with pending intent", link)
				}
				for pattern, count := range markers {
					matches, err := filepath.Glob(filepath.Join(state, pattern))
					require.NoError(t, err)
					require.Len(t, matches, count, pattern)
					t.Logf("%s found %d", pattern, len(matches))
				}
				if scenario == "resume" {
					require.ErrorContains(t, err, "exit status 42")
				} else {
					require.ErrorContains(t, err, "exit status 1")
				}
				if scenario == "restart" {
					saved = restart("retry")
					break
				}
				_, err = s.Delete(ctx, &api.DeleteRequest{ID: id})
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
				t.Logf("delete: %v", err)
				saved = checkpoint(s, "retry", false)
				if link != "" {
					require.NoFileExists(t, link)
				}
			}
			if scenario != "restart" && scenario != "chain" {
				_, err = s.Delete(ctx, &api.DeleteRequest{ID: id})
				require.NoError(t, err)
			}
			_, read, _ := client("c", saved)
			got := read("?")
			require.Equal(t, want, got)
			t.Logf("%s restored %s", scenario, got)
		})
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

func publicationService(t *testing.T, root, rw, ro string) (*sandboxService, *runsc.Handler) {
	t.Helper()
	bin := os.Getenv("INCREMENTAL_RUNSC")
	fs := filepath.Join(root, "cache")
	require.NoError(t, os.MkdirAll(fs, 0700))
	cfg := config.Config{RootDir: root}
	cfg.DisableCgroup = true
	cfg.RuntimeConfig.FilestoreDir = fs
	// Change the node setting on restart. Existing sandboxes retain their tracking epoch.
	cfg.RuntimeConfig.Runsc = config.RunscConfig{CheckpointMode: "incremental", Platform: "systrap", MemoryDirtyTracking: os.Getenv("RECOVER_ROOT") == "", CheckpointRWRoot: rw, CheckpointRORoot: ro, LazyDemandOnly: true}
	loader, err := svc.NewBundleLoader("", filepath.Join(root, "containers"))
	require.NoError(t, err)
	h, err := runsc.NewHandler(cfg, bin, loader)
	require.NoError(t, err)
	s := newTestService(t, map[string]svc.Handler{"runsc": h})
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
	_, pending, err := h.CheckpointState(id)
	require.NoError(t, err)
	dst := os.Getenv("RECOVER_DIR")
	require.Equal(t, filepath.Base(dst) == "retry", pending)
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
	cfg.RuntimeConfig.FilestoreDir = "/dev/shm"
	check(bin, "FICLONE")
	cfg.RuntimeConfig.Runsc.CheckpointMode = "reflink"
	check(bin, "FICLONE")
}
