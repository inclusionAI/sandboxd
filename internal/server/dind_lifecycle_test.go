package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

func testDinDRecord(id, sandboxID string) dindRecord {
	return dindRecord{LifecycleVersion: dindLifecycleVersion, CollectionID: id, SandboxID: sandboxID,
		TenantID: "tenant", LayoutDigest: strings.Repeat("1", 64), TokenSHA256: strings.Repeat("2", 64)}
}

func TestRunCollectsNewOrphansWhileSandboxManagerIsRunning(t *testing.T) {
	h := newTestService(t, map[string]svc.Handler{"runsc": svc.NewFakeRuntimeHandler()})
	h.config.DinD = &config.DinDConfig{Root: t.TempDir()}
	h.recoveryReady.Store(false)
	module, err := imagemanager.NewModule(imagemanager.Config{
		Root: t.TempDir(), DisableCgroup: true,
		OSSTemplate: "../../configs/oss.json", NydusTemplate: "../../configs/registry.json",
		OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	h.imageMod = module
	defer module.Stop()
	done := make(chan error, 1)
	go func() { done <- h.Run() }()
	defer func() {
		h.sandboxManager.Stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("sandbox manager did not stop")
			return
		}
		if h.cleanupCancel != nil {
			close(h.cleanupCancel)
			h.cleanupWait.Wait()
		}
	}()
	deadline := time.Now().Add(time.Second)
	for !h.recoveryReady.Load() {
		if time.Now().After(deadline) {
			t.Fatal("service did not complete recovery")
		}
		time.Sleep(time.Millisecond)
	}
	// Create after recovery: only periodic GC can observe this orphan.
	id := strings.Repeat("e", 32)
	root := h.config.DinDStateRoot()
	if err := os.MkdirAll(filepath.Join(root, "records"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := h.dindLeases().Create(id); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "records", id+".json")
	if err := writePrivateJSON(path, testDinDRecord(id, "sbox-orphan"), 0600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(15 * time.Second)
	for {
		// Unprivileged CI may defer the unmount. Either successful reclamation
		// or a durable retirement fence proves online collection actually ran.
		_, recordErr := os.Stat(path)
		_, retiredErr := os.Stat(filepath.Join(root, "retired", id))
		if os.IsNotExist(recordErr) || retiredErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("orphan was not collected while sandbox manager was running")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-done:
		done <- err
		t.Fatal("manager exited before shutdown")
	default:
	}
}

func TestLegacyManagedCollectionIsNeverCollectedFromMissingReferences(t *testing.T) {
	h := dindTestService(t)
	id := strings.Repeat("b", 32)
	if err := os.Mkdir(filepath.Join(h.config.DinDStateRoot(), "records"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.config.DinDStateRoot(), "records", id+".json")
	if err := writePrivateJSON(path, dindRecord{CollectionID: id}, 0600); err != nil {
		t.Fatal(err)
	}
	if done, err := h.collectDinDCollection(context.Background(), id); done || err == nil {
		t.Fatalf("legacy record collected: %v %v", done, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("legacy ownership was removed")
	}
}

func TestDinDOwnerPinRequiresMatchingMetadataAndLease(t *testing.T) {
	h := dindTestService(t)
	root := h.config.DinDStateRoot()
	ctx := t.Context()
	require.NoError(t, os.Mkdir(filepath.Join(root, "records"), 0700))
	record := testDinDRecord(strings.Repeat("a", 32), "sbox-test")
	require.NoError(t, writePrivateJSON(filepath.Join(root, "records", record.CollectionID+".json"), record, 0600))
	require.NoError(t, h.dindLeases().Create(record.CollectionID))
	release, err := h.claimDinDSandbox(ctx, &record)
	require.NoError(t, err)
	meta := &runtime.SandboxMetadata{ID: record.SandboxID, RuntimeHandler: "runsc", DindCollectionID: record.CollectionID, Labels: map[string]string{"akernel.dind.collection": "foreign", "akernel.dind.owner": "foreign"}}
	path, err := h.dindOwnerPin(ctx, record.SandboxID, meta)
	require.NoError(t, err)
	require.FileExists(t, path)
	for _, other := range []*runtime.SandboxMetadata{
		{ID: record.SandboxID}, {ID: "sbox-another", DindCollectionID: record.CollectionID},
		{ID: record.SandboxID, RuntimeHandler: "runsc", DindCollectionID: "foreign"},
		{ID: record.SandboxID, RuntimeHandler: "runc", DindCollectionID: record.CollectionID},
	} {
		_, err := h.dindOwnerPin(ctx, record.SandboxID, other)
		require.Error(t, err)
		require.FileExists(t, path)
	}
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.WriteFile(path, nil, 0600))
	_, err = h.dindOwnerPin(ctx, record.SandboxID, meta)
	require.Error(t, err)
	// A delayed rollback must not unlink a substituted reference.
	release()
	require.FileExists(t, path)
	require.NoError(t, os.Remove(path))
	_, err = h.dindOwnerPin(ctx, record.SandboxID, meta)
	require.Error(t, err)
	require.NoError(t, os.Link(filepath.Join(root, "leases", record.CollectionID), path))
	release()
	require.NoFileExists(t, path)
}

// Use the production constructor so record checks cannot move in front of
// Pod identity, mount or reboot-fence checks without failing this regression.
func TestDinDStartupAfterPodReplacement(t *testing.T) {
	hostname, err := os.Hostname()
	require.NoError(t, err)
	for _, tc := range []string{"changed", "changed-unreferenced", "same", "first-with-state", "unreadable", "malformed-stamp", "mounted", "unsafe-path", "reboot-fence", "valid"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			store := filepath.Join(root, "store")
			dind := filepath.Join(root, "custom-dind")
			id := strings.Repeat("a", 32)
			cfg := filepath.Join(root, "sandboxd.toml")
			require.NoError(t, os.MkdirAll(store, 0700))
			stamp := filepath.Join(store, ".pod_host")
			previous := "previous-pod"
			if tc == "same" || tc == "valid" {
				previous = hostname
			}
			if tc == "malformed-stamp" {
				previous = "invalid\nidentity"
			}
			if tc == "unreadable" {
				require.NoError(t, os.Mkdir(stamp, 0700))
			} else if tc != "first-with-state" {
				require.NoError(t, os.WriteFile(stamp, []byte(previous), 0600))
			}
			require.NoError(t, os.MkdirAll(filepath.Join(dind, "records"), 0700))
			unrelatedFile := filepath.Join(dind, "unrelated.txt")
			unrelatedDirFile := filepath.Join(dind, "unrelated-dir", "keep.txt")
			require.NoError(t, os.WriteFile(unrelatedFile, []byte("keep-file"), 0600))
			require.NoError(t, os.MkdirAll(filepath.Dir(unrelatedDirFile), 0700))
			require.NoError(t, os.WriteFile(unrelatedDirFile, []byte("keep-dir"), 0600))
			record := testDinDRecord(id, "")
			record.LifecycleVersion = 1
			if tc == "valid" {
				record.SandboxID = "sbox-live"
				record.LifecycleVersion = dindLifecycleVersion
			}
			recordPath := filepath.Join(dind, "records", id+".json")
			require.NoError(t, writePrivateJSON(recordPath, record, 0600))
			service := &sandboxService{}
			service.config.DinD = &config.DinDConfig{Root: dind}
			require.NoError(t, service.dindLeases().Create(id))
			if tc == "changed" {
				// Old owner/pending links, persisted sandbox metadata and stale
				// runsc state files must not block a confirmed Pod replacement.
				require.NoError(t, os.Link(filepath.Join(dind, "leases", id), filepath.Join(dind, "owners", "old-owner")))
				require.NoError(t, os.Link(filepath.Join(dind, "leases", id), filepath.Join(dind, "pending", id+"."+strings.Repeat("b", 32))))
				dir := filepath.Join(root, "containers", "sbox-live")
				require.NoError(t, os.MkdirAll(dir, 0700))
				data, err := proto.Marshal(&runtime.SandboxMetadata{ID: "sbox-live", DindCollectionID: id})
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxMetaFile), data, 0600))
				runscDir := filepath.Join(root, config.RuntimeNameRunsc)
				require.NoError(t, os.MkdirAll(runscDir, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(runscDir, "sbox-unrelated_sandbox:sbox-unrelated.state"), nil, 0600))
			}
			if tc == "mounted" {
				mount := filepath.Join(dind, "collections", id)
				require.NoError(t, os.MkdirAll(mount, 0700))
				if err := unix.Mount(mount, mount, "", unix.MS_BIND, ""); err != nil {
					if err == unix.EPERM {
						t.Skip("private bind mount unavailable")
					}
					t.Fatal(err)
				}
				t.Cleanup(func() { require.NoError(t, unix.Unmount(mount, 0)) })
			}
			if tc == "unsafe-path" {
				alias := filepath.Join(root, "alias")
				require.NoError(t, os.Symlink(dind, alias))
				dind = alias
			}
			if tc == "reboot-fence" {
				t.Setenv("AKERNEL_REBOOT_FENCE_PATH", filepath.Join(dind, "reboot-fence.json"))
			}
			text := fmt.Sprintf(`rootDir = %q
storeDir = %q
[plugin.resource]
disable_cgroup = true
[plugin.image]
root = %q
oss_template = "../../configs/oss.json"
nydus_template = "../../configs/registry.json"
oss_auths_path = "../../configs/oss_auths.json"
registry_auths_path = "../../configs/registry_auths.json"
[plugin.dind]
root = %q
`, root, store, filepath.Join(root, "images"), dind)
			require.NoError(t, os.WriteFile(cfg, []byte(text), 0600))
			nodeCfg, loadErr := LoadNodeConfig(root, cfg)
			require.NoError(t, loadErr)
			svc, err := NewSandboxService(nodeCfg)
			switch tc {
			case "changed", "changed-unreferenced", "valid":
				require.NoError(t, err)
				t.Cleanup(svc.Shutdown)
				if tc != "valid" {
					for _, part := range []string{"records", "leases", "collections", "retired", "owners", "pending"} {
						require.NoDirExists(t, filepath.Join(dind, part))
					}
					require.NoDirExists(t, filepath.Join(root, "containers", "sbox-live"))
				} else {
					require.FileExists(t, recordPath)
				}
				require.FileExists(t, unrelatedFile)
				require.FileExists(t, unrelatedDirFile)
				b, err := os.ReadFile(stamp)
				require.NoError(t, err)
				require.Equal(t, hostname, string(b))
			default:
				require.Error(t, err)
				require.FileExists(t, recordPath)
				require.FileExists(t, unrelatedFile)
				require.FileExists(t, unrelatedDirFile)
				switch tc {
				case "same":
					require.ErrorContains(t, err, "drain")
				case "mounted":
					require.ErrorContains(t, err, "mounted")
				case "reboot-fence":
					require.ErrorContains(t, err, "reboot fence")
				}
				if tc != "unreadable" && tc != "first-with-state" {
					b, err := os.ReadFile(stamp)
					require.NoError(t, err)
					require.Equal(t, previous, string(b))
				}
			}
		})
	}
}

func TestDeleteIgnoresCallerDinDLabels(t *testing.T) {
	handler := &recordingDeleteHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler()}
	h := newTestService(t, map[string]svc.Handler{"runsc": handler})
	record := testDinDRecord(strings.Repeat("c", 32), "sbox-owner")
	root := h.config.DinDStateRoot()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "records"), 0700))
	require.NoError(t, writePrivateJSON(filepath.Join(root, "records", record.CollectionID+".json"), record, 0600))
	require.NoError(t, h.dindLeases().Create(record.CollectionID))
	_, err := h.claimDinDSandbox(t.Context(), &record)
	require.NoError(t, err)
	owner := record.ownerFile()
	pin := filepath.Join(h.ownerDirectory(record.SandboxID), owner)
	for i, labels := range []map[string]string{
		{"akernel.dind.collection": record.CollectionID}, {"akernel.dind.owner": owner},
		{"akernel.dind.collection": record.CollectionID, "akernel.dind.owner": owner},
		{"akernel.dind.collection": "foreign", "akernel.dind.owner": "foreign"},
	} {
		id := fmt.Sprintf("sbox-ordinary-%d", i)
		meta := &runtime.SandboxMetadata{ID: id, RuntimeHandler: "runsc", Labels: labels}
		if i == 3 {
			id = record.SandboxID
			meta.ID = id
			meta.DindCollectionID = record.CollectionID
		}
		dir := filepath.Join(h.config.RootDir, "containers", id)
		require.NoError(t, os.MkdirAll(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxSpecFile), []byte(`{"process":{"cwd":"/"},"linux":{},"annotations":{}}`), 0600))
		require.NoError(t, h.sandboxManager.StoreMetadata(id, meta))
		_, err := h.Delete(t.Context(), &runtime.DeleteRequest{ID: id, Timeout: 5})
		require.NoError(t, err)
		if i < 3 {
			require.FileExists(t, pin)
		} else {
			require.NoFileExists(t, pin)
		}
	}
}

func TestDinDRecoveryFromPersistedOwnership(t *testing.T) {
	h := newTestService(t, nil)
	root := h.config.DinDStateRoot()
	id := strings.Repeat("d", 32)
	record := testDinDRecord(id, "sbox-live")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "records"), 0700))
	require.NoError(t, writePrivateJSON(filepath.Join(root, "records", id+".json"), record, 0600))
	require.NoError(t, h.dindLeases().Create(id))
	release, err := h.claimDinDSandbox(t.Context(), &record)
	require.NoError(t, err)
	defer release()
	pin := filepath.Join(h.ownerDirectory(record.SandboxID), record.ownerFile())
	require.ErrorContains(t, h.recoverDinDCollections(t.Context()), "unmatched")
	require.FileExists(t, pin)
	dir := filepath.Join(h.config.RootDir, "containers", record.SandboxID)
	require.NoError(t, os.MkdirAll(dir, 0700))
	meta := &runtime.SandboxMetadata{ID: record.SandboxID, RuntimeHandler: "runsc", DindCollectionID: record.CollectionID, Labels: map[string]string{"akernel.dind.owner": "user", "akernel.dind.collection": "user"}}
	data, err := proto.Marshal(meta)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxMetaFile), data, 0600))
	require.NoError(t, h.sandboxManager.TrackPersistedSandbox(record.SandboxID))
	sb, err := h.sandboxManager.Get(record.SandboxID)
	require.NoError(t, err)
	_, err = h.dindOwnerPin(t.Context(), sb.Metadata.ID, sb.Metadata)
	require.NoError(t, err)
	collection := filepath.Join(root, "collections", id)
	require.NoError(t, os.MkdirAll(collection, 0700))
	if err := unix.Mount(collection, collection, "", unix.MS_BIND, ""); err != nil {
		if err == unix.EPERM {
			t.Skip("private bind mount unavailable")
		}
		t.Fatal(err)
	}
	defer unix.Unmount(collection, 0)
	require.NoError(t, unix.Mount("", collection, "", unix.MS_SHARED, ""))
	module, err := imagemanager.NewModule(imagemanager.Config{Root: t.TempDir(), DisableCgroup: true, ManagedPulls: true, OSSTemplate: "../../configs/oss.json", NydusTemplate: "../../configs/registry.json", OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json"})
	require.NoError(t, err)
	defer module.Stop()
	h.imageMod = module
	require.NoError(t, h.recoverDinDCollections(t.Context()))
	require.FileExists(t, pin)
	sb.Metadata.DindCollectionID = ""
	require.ErrorContains(t, h.recoverDinDCollections(t.Context()), "no matching sandbox metadata")
	require.FileExists(t, pin)
}

func TestIntegrationDinDInterruptedStart(t *testing.T) {
	record := testDinDRecord(strings.Repeat("c", 32), "sbox-interrupted")
	const (
		childRoot  = "SANDBOXD_TEST_INTERRUPTED_DIND_ROOT"
		childStage = "SANDBOXD_TEST_INTERRUPTED_DIND_STAGE"
	)
	if root := os.Getenv(childRoot); root != "" {
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); errors.Is(err, unix.EPERM) {
			os.Exit(77)
		} else {
			require.NoError(t, err)
		}
		h := &sandboxService{}
		h.config.RootDir = root
		h.config.DinD = &config.DinDConfig{AllowedTenants: []string{"tenant"}}
		_, err := h.prepareDinDCollection(t.Context(), &record, "")
		require.NoError(t, err)
		if os.Getenv(childStage) != "pending" {
			_, err = h.claimDinDSandbox(t.Context(), &record)
			require.NoError(t, err)
		}
		if os.Getenv(childStage) == "published" {
			mgr, err := sandbox.NewManager(root, cmap.New[svc.Handler](), make(chan bool, 1), nil, 10)
			require.NoError(t, err)
			bundle := filepath.Join(root, "containers", record.SandboxID)
			require.NoError(t, os.MkdirAll(bundle, 0700))
			require.NoError(t, os.WriteFile(filepath.Join(bundle, config.SandboxSpecFile), []byte(`{"linux":{}}`), 0600))
			require.NoError(t, mgr.PersistMetadata(record.SandboxID, &runtime.SandboxMetadata{
				ID:               record.SandboxID,
				RuntimeHandler:   config.RuntimeNameRunsc,
				DindCollectionID: record.CollectionID,
			}))
		}
		require.NoError(t, unix.Kill(os.Getpid(), unix.SIGKILL))
		return
	}
	hostname, err := os.Hostname()
	require.NoError(t, err)
	for _, pod := range []string{"same", "changed"} {
		stages := []string{"pending", "owner-directory", "owner", "sandbox-directory", "published", "runtime-state", "unknown-link", "missing-published-owner", "delete-mounted", "delete-unmounted"}
		if pod == "changed" {
			stages = []string{"pending", "owner-directory", "owner", "sandbox-directory", "published", "unrelated-runtime-state", "unknown-link", "missing-published-owner", "mounted"}
		}
		for _, stage := range stages {
			t.Run(pod+"/"+stage, func(t *testing.T) {
				h := newTestService(t, nil)
				h.config.DinD = &config.DinDConfig{AllowedTenants: []string{"tenant"}}
				root := h.config.DinDStateRoot()
				record := record
				// Exercise the same publication boundaries as Start, then restart
				// without running any of the failed process's deferred cleanup.
				var err error
				collection := filepath.Join(root, "collections", record.CollectionID)
				ownerDir := h.ownerDirectory(record.SandboxID)
				useChild := stage == "pending" || stage == "owner" || (pod == "changed" && stage == "published")
				if useChild {
					cmd := exec.Command(os.Args[0], "-test.run=^TestIntegrationDinDInterruptedStart$")
					cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
					cmd.Env = append(os.Environ(), childRoot+"="+h.config.RootDir, childStage+"="+stage)
					output, err := cmd.CombinedOutput()
					if errors.Is(err, unix.EPERM) {
						t.Skip("private mount namespace unavailable")
					}
					var exit *exec.ExitError
					require.ErrorAs(t, err, &exit, string(output))
					if exit.ExitCode() == 77 {
						t.Skip("private mount namespace unavailable")
					}
					require.Equal(t, syscall.SIGKILL, exit.ProcessState.Sys().(syscall.WaitStatus).Signal(), string(output))
					if stage == "pending" {
						require.NoDirExists(t, ownerDir)
					} else {
						require.FileExists(t, filepath.Join(ownerDir, record.ownerFile()))
					}
					bundle := filepath.Join(h.config.RootDir, "containers", record.SandboxID)
					if stage == "published" {
						require.FileExists(t, filepath.Join(bundle, config.SandboxMetaFile))
						require.FileExists(t, filepath.Join(bundle, config.SandboxSpecFile))
					} else {
						require.NoFileExists(t, filepath.Join(bundle, config.SandboxMetaFile))
					}
				} else {
					_, err = h.prepareDinDCollection(t.Context(), &record, "")
					if errors.Is(err, unix.EPERM) {
						t.Skip("private bind mount unavailable")
					}
					require.NoError(t, err)
					t.Cleanup(func() { _ = unix.Unmount(collection, 0) })
					if stage == "owner-directory" {
						require.NoError(t, os.Mkdir(ownerDir, 0700))
					} else if stage != "pending" {
						_, err = h.claimDinDSandbox(t.Context(), &record)
						require.NoError(t, err)
					}
				}
				sandboxRoot := filepath.Join(h.config.RootDir, "containers")
				switch stage {
				case "sandbox-directory":
					require.NoError(t, os.MkdirAll(filepath.Join(sandboxRoot, record.SandboxID), 0700))
				case "published":
					if !useChild {
						bundle := filepath.Join(sandboxRoot, record.SandboxID)
						require.NoError(t, os.MkdirAll(bundle, 0700))
						require.NoError(t, os.WriteFile(filepath.Join(bundle, config.SandboxSpecFile), []byte(`{"linux":{}}`), 0600))
						require.NoError(t, h.sandboxManager.PersistMetadata(record.SandboxID, &runtime.SandboxMetadata{ID: record.SandboxID, RuntimeHandler: "runsc", DindCollectionID: record.CollectionID}))
						require.NoError(t, h.sandboxManager.TrackPersistedSandbox(record.SandboxID))
					}
				case "delete-mounted", "delete-unmounted":
					meta := &runtime.SandboxMetadata{ID: record.SandboxID, RuntimeHandler: "runsc", DindCollectionID: record.CollectionID}
					require.NoError(t, h.sandboxManager.PersistMetadata(record.SandboxID, meta))
					require.NoError(t, h.dindLeases().Pin(t.Context(), record.CollectionID, filepath.Join(root, "pending", record.CollectionID+".release")))
					require.NoError(t, h.releaseDinDOwner(t.Context(), record.CollectionID, filepath.Join(ownerDir, record.ownerFile())))
					h.config.DinD = nil // recovery must also work with new pulls disabled
				case "missing-published-owner":
					require.NoError(t, h.sandboxManager.PersistMetadata(record.SandboxID, &runtime.SandboxMetadata{ID: record.SandboxID, RuntimeHandler: "runsc", DindCollectionID: record.CollectionID}))
					require.NoError(t, os.Remove(filepath.Join(ownerDir, record.ownerFile())))
				case "runtime-state":
					dir := filepath.Join(h.config.RootDir, "runsc")
					require.NoError(t, os.MkdirAll(dir, 0700))
					require.NoError(t, os.WriteFile(filepath.Join(dir, record.SandboxID+"_sandbox:"+record.SandboxID+".state"), nil, 0600))
				case "unrelated-runtime-state":
					dir := filepath.Join(h.config.RootDir, "runsc")
					require.NoError(t, os.MkdirAll(dir, 0700))
					require.NoError(t, os.WriteFile(filepath.Join(dir, "sbox-unrelated_sandbox:sbox-unrelated.state"), nil, 0600))
				case "unknown-link":
					require.NoError(t, os.Link(filepath.Join(root, "leases", record.CollectionID), filepath.Join(t.TempDir(), "foreign")))
				}
				if !useChild && stage != "mounted" && stage != "delete-mounted" && (stage != "published" || pod == "changed") {
					require.NoError(t, unix.Unmount(collection, 0))
				}
				var stampPath string
				var unrelated string
				if pod == "changed" {
					unrelated = filepath.Join(root, "unrelated.txt")
					require.NoError(t, os.WriteFile(unrelated, []byte("keep"), 0600))
					store := filepath.Join(t.TempDir(), "store")
					require.NoError(t, os.MkdirAll(store, 0700))
					stampPath = filepath.Join(store, ".pod_host")
					require.NoError(t, os.WriteFile(stampPath, []byte("previous-pod"), 0600))
					if stage == "published" {
						cfg := filepath.Join(t.TempDir(), "sandboxd.toml")
						text := fmt.Sprintf(`rootDir = %q
storeDir = %q
[plugin.resource]
disable_cgroup = true
[plugin.image]
root = %q
oss_template = "../../configs/oss.json"
nydus_template = "../../configs/registry.json"
oss_auths_path = "../../configs/oss_auths.json"
registry_auths_path = "../../configs/registry_auths.json"
[plugin.dind]
root = %q
`, h.config.RootDir, store, filepath.Join(t.TempDir(), "images"), root)
						require.NoError(t, os.WriteFile(cfg, []byte(text), 0600))
						nodeCfg, loadErr := LoadNodeConfig(h.config.RootDir, cfg)
						require.NoError(t, loadErr)
						restarted, startErr := NewSandboxService(nodeCfg)
						err = startErr
						if restarted != nil {
							t.Cleanup(restarted.Shutdown)
						}
					} else {
						err = resetStateIfPodChanged(store, h.config.RootDir, "", root)
					}
				} else {
					module, e := imagemanager.NewModule(imagemanager.Config{Root: t.TempDir(), ManagedPulls: true, DisableCgroup: true, OSSTemplate: "../../configs/oss.json", NydusTemplate: "../../configs/registry.json", OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json"})
					require.NoError(t, e)
					defer module.Stop()
					h.imageMod = module
					if err = h.recoverPendingDinDStarts(t.Context()); err == nil {
						err = h.recoverDinDCollections(t.Context())
					}
				}
				recordPath := filepath.Join(root, "records", record.CollectionID+".json")
				switch {
				case pod == "changed" && stage == "mounted":
					require.Error(t, err)
					require.FileExists(t, recordPath)
					require.DirExists(t, ownerDir)
					require.FileExists(t, unrelated)
					b, readErr := os.ReadFile(stampPath)
					require.NoError(t, readErr)
					require.Equal(t, "previous-pod", string(b))
				case pod == "changed":
					require.NoError(t, err)
					require.NoFileExists(t, recordPath)
					require.NoDirExists(t, ownerDir)
					require.NoDirExists(t, filepath.Join(sandboxRoot, record.SandboxID))
					require.FileExists(t, unrelated)
					b, readErr := os.ReadFile(stampPath)
					require.NoError(t, readErr)
					require.Equal(t, hostname, string(b))
				case stage == "runtime-state" || stage == "unknown-link" || stage == "missing-published-owner":
					require.Error(t, err)
					require.FileExists(t, recordPath)
					require.DirExists(t, ownerDir)
				case stage == "published":
					require.NoError(t, err)
					require.FileExists(t, filepath.Join(ownerDir, record.ownerFile()))
					pins, err := os.ReadDir(filepath.Join(root, "pending"))
					require.NoError(t, err)
					require.Empty(t, pins)
				default:
					require.NoError(t, err)
					require.NoFileExists(t, recordPath)
					require.NoDirExists(t, ownerDir)
					if strings.HasPrefix(stage, "delete-") {
						require.NoFileExists(t, filepath.Join(sandboxRoot, record.SandboxID, config.SandboxMetaFile))
						require.NoError(t, h.deleteSandboxRuntime(t.Context(), record.SandboxID))
						require.NoError(t, h.deleteSandboxRuntime(t.Context(), record.SandboxID))
					}
					_, _, err = h.initialACLBindings()
					require.NoError(t, err)
					_, err = h.sandboxManager.ReserveID(record.SandboxID)
					require.NoError(t, err)
				}
			})
		}
	}
}

// An in-flight runsc launch can outlive sandboxd without having returned
// from Start. Reopen the real manager, which recycles bundles without meta.pb.
func TestDinDInterruptedPublication(t *testing.T) {
	for _, stage := range []string{"spec", "directory", "owner", "foreign", "xpu", "xpu-before-spec"} {
		t.Run(stage, func(t *testing.T) {
			h := newTestService(t, nil)
			id := "sbox-interrupted"
			root := h.config.DinDStateRoot()
			record := testDinDRecord(strings.Repeat("c", 32), id)
			require.NoError(t, os.MkdirAll(filepath.Join(root, "records"), 0700))
			require.NoError(t, writePrivateJSON(filepath.Join(root, "records", record.CollectionID+".json"), record, 0600))
			require.NoError(t, h.dindLeases().Create(record.CollectionID))
			_, err := h.pinDinDOperation(t.Context(), record.CollectionID, nil)
			require.NoError(t, err)
			bundle := filepath.Join(h.config.RootDir, "containers", id)
			require.NoError(t, os.MkdirAll(bundle, 0700))
			if strings.HasPrefix(stage, "xpu") {
				require.NoError(t, h.sandboxManager.PersistMetadata(id, &runtime.SandboxMetadata{
					ID: id, RuntimeHandler: "runsc", Labels: map[string]string{xpuStartPendingLabel: "true"},
				}))
			}
			if stage != "xpu-before-spec" {
				source := filepath.Join(root, "collections", record.CollectionID)
				if stage == "foreign" {
					source += "-foreign"
				}
				spec := fmt.Sprintf(`{"linux":{},"mounts":[{"destination":"/opt/akernel-images","type":"bind","source":%q}],"annotations":{"sandbox.akernel.dev/resource-cgroup":"test-group"}}`, source)
				require.NoError(t, os.WriteFile(filepath.Join(bundle, config.SandboxSpecFile), []byte(spec), 0600))
			}
			switch stage {
			case "directory":
				require.NoError(t, os.Mkdir(h.ownerDirectory(id), 0700))
			case "owner":
				_, err := h.claimDinDSandbox(t.Context(), &record)
				require.NoError(t, err)
			}
			h.sandboxManager.Stop()
			err = h.recoverPendingDinDStarts(t.Context())
			if stage == "foreign" {
				require.ErrorContains(t, err, "unresolved")
				require.NoFileExists(t, filepath.Join(bundle, config.SandboxMetaFile))
				pins, err := os.ReadDir(filepath.Join(root, "pending"))
				require.NoError(t, err)
				require.Len(t, pins, 1)
				return
			}
			require.NoError(t, err)
			require.NoError(t, h.recoverPendingDinDStarts(t.Context()))
			h.sandboxManager, err = sandbox.NewManager(h.config.RootDir, h.serviceHandler, make(chan bool, 10), nil, 10)
			require.NoError(t, err)
			defer h.sandboxManager.Stop()
			// Enable inventory after loading so the fake Wait cannot publish
			// an exit concurrently with checking the recovered bundle.
			h.serviceHandler.Set("runsc", svc.NewFakeRuntimeHandler())
			sb, err := h.sandboxManager.Get(id)
			require.NoError(t, err)
			if stage == "xpu-before-spec" {
				require.Empty(t, sb.Metadata.DindCollectionID)
				_, retained, err := h.initialACLBindings()
				require.NoError(t, err)
				require.True(t, retained[id])
			} else {
				require.Equal(t, record.CollectionID, sb.Metadata.DindCollectionID)
				path, err := h.dindOwnerPin(t.Context(), id, sb.Metadata)
				require.NoError(t, err)
				require.FileExists(t, path)
				leases, err := sandbox.PublishedCgroupLeases(filepath.Dir(bundle))
				require.NoError(t, err)
				require.Equal(t, []string{"test-group"}, leases)
			}
			if strings.HasPrefix(stage, "xpu") {
				require.Equal(t, "true", sb.Metadata.Labels[xpuStartPendingLabel])
			}
		})
	}
}

func TestDinDXPURollbackRetainsPendingAttempt(t *testing.T) {
	handler := &retryXPUStartDelete{fail: true}
	h := newTestService(t, map[string]svc.Handler{"runsc": handler})
	defer h.sandboxManager.Stop()
	id := "sbox-xpu-dind"
	record := testDinDRecord(strings.Repeat("e", 32), id)
	root := h.config.DinDStateRoot()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "records"), 0700))
	require.NoError(t, writePrivateJSON(filepath.Join(root, "records", record.CollectionID+".json"), record, 0600))
	require.NoError(t, h.dindLeases().Create(record.CollectionID))
	meta := &runtime.SandboxMetadata{ID: id, RuntimeHandler: "runsc", Labels: map[string]string{xpuStartPendingLabel: "true"}}
	require.NoError(t, h.sandboxManager.PersistMetadata(id, meta))
	require.ErrorContains(t, h.rollbackXPUStart(id, meta, sandbox.OccupiedResource{}, &record), "runtime still live")
	sb, err := h.sandboxManager.Get(id)
	require.NoError(t, err)
	path, err := h.dindOwnerPin(t.Context(), id, sb.Metadata)
	require.NoError(t, err)
	require.FileExists(t, path)
	handler.fail = false
	h.reapFailedXPUStarts()
	require.NoFileExists(t, path)
}

// Restart from disk without running the failed Start's rollback.
func TestDinDStartPublication(t *testing.T) {
	for _, stage := range []string{"partial", "conflict", "cancel", "before-pin", "pending", "live", "missing", "corrupt", "mismatch"} {
		t.Run(stage, func(t *testing.T) {
			h := newTestService(t, nil)
			h.sandboxManager.Stop()
			ctx := t.Context()
			root := h.config.DinDStateRoot()
			id := strings.Repeat("a", 32)
			record := testDinDRecord(id, "sbox-publish")
			path := filepath.Join(root, "records", id+".json")
			staged := filepath.Join(root, "leases", id+".json")
			pending := filepath.Join(root, "pending")
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
			require.NoError(t, h.dindLeases().Create(id))
			restarted := &sandboxService{config: h.config}
			switch stage {
			case "partial":
				require.NoError(t, os.WriteFile(staged, []byte("{"), 0600))
				_, published, err := h.publishDinDStart(ctx, &record)
				require.ErrorIs(t, err, os.ErrExist)
				require.False(t, published)
				require.Empty(t, mustReadPending(t, pending))
				require.NoFileExists(t, path)
				require.NoError(t, validateDinDRecords(root))
				require.NoError(t, restarted.recoverPendingDinDStarts(ctx))
				return
			case "conflict":
				other := testDinDRecord(id, "sbox-other")
				require.NoError(t, writePrivateJSON(path, other, 0600))
			case "cancel":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			case "before-pin":
				// Force the pending link to fail after the record becomes visible.
				require.NoError(t, os.Remove(pending))
			}
			_, published, err := h.publishDinDStart(ctx, &record)
			require.NoFileExists(t, staged)
			switch stage {
			case "conflict", "cancel":
				require.Error(t, err)
				require.False(t, published)
				require.Empty(t, mustReadPending(t, pending))
				if stage == "conflict" {
					got, err := readDinDRecord(root, id)
					require.NoError(t, err)
					require.Equal(t, "sbox-other", got.SandboxID)
				} else {
					require.NoFileExists(t, path)
				}
				return
			case "before-pin":
				require.Error(t, err)
				require.True(t, published)
				require.NoError(t, validateDinDRecords(root))
				require.NoError(t, restarted.recoverPendingDinDStarts(ctx))
				collected, err := h.dindLeases().Collect(ctx, id, func() error { return os.Remove(path) })
				require.NoError(t, err)
				require.True(t, collected)
				require.NoFileExists(t, filepath.Join(root, "leases", id))
				return
			}
			require.NoError(t, err)
			require.True(t, published)
			require.Len(t, mustReadPending(t, pending), 1)
			got, err := readDinDRecord(root, id)
			require.NoError(t, err)
			require.Equal(t, record, got)
			switch stage {
			case "missing", "corrupt", "mismatch":
				switch stage {
				case "missing":
					require.NoError(t, os.Remove(path))
				case "mismatch":
					require.NoError(t, os.Remove(path))
					other := testDinDRecord(strings.Repeat("b", 32), record.SandboxID)
					require.NoError(t, writePrivateJSON(path, other, 0600))
				case "corrupt":
					require.NoError(t, os.WriteFile(path, []byte("{"), 0600))
				}
				require.Error(t, restarted.recoverPendingDinDStarts(ctx))
				require.Len(t, mustReadPending(t, pending), 1)
				return
			case "live":
				_, err := h.claimDinDSandbox(ctx, &record)
				require.NoError(t, err)
				bundle := filepath.Join(h.config.RootDir, "containers", record.SandboxID)
				require.NoError(t, os.MkdirAll(bundle, 0700))
				data, err := proto.Marshal(&runtime.SandboxMetadata{ID: record.SandboxID, RuntimeHandler: "runsc", DindCollectionID: id})
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(bundle, config.SandboxMetaFile), data, 0600))
			}
			require.NoError(t, validateDinDRecords(root))
			require.NoError(t, restarted.recoverPendingDinDStarts(ctx))
			require.NoError(t, restarted.recoverPendingDinDStarts(ctx))
			require.Empty(t, mustReadPending(t, pending))
			collected, err := restarted.dindLeases().Collect(ctx, id, func() error { return os.Remove(path) })
			require.NoError(t, err)
			require.Equal(t, stage != "live", collected)
			if stage == "live" {
				require.FileExists(t, path)
				require.NoError(t, restarted.dindLeases().VerifyPin(ctx, id, filepath.Join(h.ownerDirectory(record.SandboxID), record.ownerFile())))
			}
		})
	}
}

func mustReadPending(t *testing.T, path string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(path)
	require.NoError(t, err)
	return entries
}

// A crash before publication leaves no record for startup GC to enumerate.
// A retry reserves the same sandbox ID but owns a different lease.
func TestDinDRetryAfterStagedRecord(t *testing.T) {
	ctx := t.Context()
	h := newTestService(t, nil)
	defer h.sandboxManager.Stop()
	root := h.config.DinDStateRoot()
	first := testDinDRecord(strings.Repeat("a", 32), "sbox-retry")
	staged := filepath.Join(root, "leases", first.CollectionID+".json")
	anchor := filepath.Join(root, "leases", first.CollectionID)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "records"), 0700))
	require.NoError(t, h.dindLeases().Create(first.CollectionID))
	require.NoError(t, writePrivateJSON(staged, first, 0600))

	require.NoError(t, validateDinDRecords(root))
	require.NoError(t, h.recoverPendingDinDStarts(ctx))
	require.NoError(t, h.recoverDinDCollections(ctx))
	require.FileExists(t, staged)
	require.FileExists(t, anchor)

	retry := testDinDRecord(strings.Repeat("b", 32), first.SandboxID)
	id := retry.CollectionID
	require.NoError(t, h.dindLeases().Create(id))
	finish, published, err := h.publishDinDStart(ctx, &retry)
	require.NoError(t, err)
	require.True(t, published)
	release, err := h.claimDinDSandbox(ctx, &retry)
	require.NoError(t, err)
	finish()
	collected, err := h.collectDinDCollection(ctx, id)
	require.NoError(t, err)
	require.False(t, collected)
	release()

	// Exercise real lease retirement with file-only cleanup in place of unmounts.
	path := filepath.Join(root, "records", id+".json")
	collected, err = h.dindLeases().Collect(ctx, id, func() error { return os.Remove(path) })
	require.NoError(t, err)
	require.True(t, collected)
	require.NoFileExists(t, path)
	require.NoFileExists(t, filepath.Join(root, "leases", id))
	require.FileExists(t, anchor)
	require.FileExists(t, staged)
}

func TestDinDCollectionAfterSandboxIDReuse(t *testing.T) {
	for _, stage := range []string{"ordinary", "same-target", "missing-spec", "original-bind", "subpath", "unknown-source", "missing-owner"} {
		t.Run(stage, func(t *testing.T) {
			ctx := t.Context()
			h := newTestService(t, map[string]svc.Handler{"runsc": svc.NewFakeRuntimeHandler()})
			id := "sbox-reused"
			record := testDinDRecord(strings.Repeat("b", 32), id)
			root := h.config.DinDStateRoot()
			require.NoError(t, os.MkdirAll(filepath.Join(root, "records"), 0700))
			path := filepath.Join(root, "records", record.CollectionID+".json")
			require.NoError(t, writePrivateJSON(path, record, 0600))
			require.NoError(t, h.dindLeases().Create(record.CollectionID))
			_, err := h.claimDinDSandbox(ctx, &record)
			require.NoError(t, err)
			storeSandboxForDelete(t, h, id)
			meta := &runtime.SandboxMetadata{ID: id, RuntimeHandler: "runsc", DindCollectionID: record.CollectionID}
			require.NoError(t, h.sandboxManager.StoreMetadata(id, meta))

			if stage == "missing-owner" {
				require.NoError(t, os.Remove(filepath.Join(h.ownerDirectory(id), record.ownerFile())))
				require.NoError(t, os.Remove(h.ownerDirectory(id)))
			} else {
				require.NoError(t, h.deleteSandboxRuntime(ctx, id))
				_, err := h.sandboxManager.ReserveID(id)
				require.NoError(t, err)
				storeSandboxForDelete(t, h, id)
				spec := filepath.Join(h.config.RootDir, "containers", id, config.SandboxSpecFile)
				switch stage {
				case "missing-spec":
					require.NoError(t, os.Remove(spec))
				case "original-bind", "subpath", "same-target", "unknown-source":
					collection := filepath.Join(root, "collections", record.CollectionID)
					source := map[string]string{
						"original-bind":  collection,
						"subpath":        filepath.Join(collection, "image"),
						"same-target":    filepath.Join(h.config.RootDir, "unrelated"),
						"unknown-source": "",
					}[stage]
					data := fmt.Sprintf(`{"linux":{},"mounts":[{"type":"bind","destination":%q,"source":%q}]}`, dindImagesTarget, source)
					require.NoError(t, os.WriteFile(spec, []byte(data), 0600))
				}
			}
			h.sandboxManager.Stop()
			h.sandboxManager, err = sandbox.NewManager(h.config.RootDir, cmap.New[svc.Handler](), make(chan bool, 10), nil, 10)
			require.NoError(t, err)
			defer h.sandboxManager.Stop()
			// Reaching the retirement fence exercises the real GC decision
			// without requiring a privileged unmount or an image service.
			_, err = h.collectDinDCollection(ctx, record.CollectionID)
			fence := filepath.Join(root, "retired", record.CollectionID)
			if stage == "ordinary" || stage == "same-target" {
				require.FileExists(t, fence, "unexpected GC refusal: %v", err)
			} else {
				require.Error(t, err)
				require.NoFileExists(t, fence)
			}
			_, err = h.sandboxManager.Get(id)
			require.NoError(t, err)
		})
	}
}

// Reopen the same files after runtime deletion, before metadata removal.
func TestDinDInterruptedDelete(t *testing.T) {
	for _, stage := range []string{"release-pin", "owner-directory", "owner-removed", "metadata-removed", "last-start-pin", "retry", "runtime-state", "wrong-link", "different-attempt"} {
		t.Run(stage, func(t *testing.T) {
			ctx := t.Context()
			handler := &retryXPUStartDelete{}
			h := newTestService(t, map[string]svc.Handler{"runsc": handler})
			id := "sbox-interrupted-delete"
			record := testDinDRecord(strings.Repeat("d", 32), id)
			root := h.config.DinDStateRoot()
			require.NoError(t, os.MkdirAll(filepath.Join(root, "records"), 0700))
			require.NoError(t, writePrivateJSON(filepath.Join(root, "records", record.CollectionID+".json"), record, 0600))
			require.NoError(t, h.dindLeases().Create(record.CollectionID))
			_, err := h.claimDinDSandbox(ctx, &record)
			require.NoError(t, err)
			meta := &runtime.SandboxMetadata{ID: id, RuntimeHandler: "runsc", DindCollectionID: record.CollectionID}
			storeSandboxForDelete(t, h, id)
			require.NoError(t, h.sandboxManager.StoreMetadata(id, meta))
			// A surviving state file stops Delete after its durable handoff.
			rundir := filepath.Join(h.config.RootDir, "runsc")
			require.NoError(t, os.MkdirAll(rundir, 0700))
			state := filepath.Join(rundir, id+"_sandbox:"+id+".state")
			require.NoError(t, os.WriteFile(state, nil, 0600))
			require.ErrorContains(t, h.deleteSandboxRuntime(ctx, id), "cannot exclude")
			pending := filepath.Join(root, "pending", record.CollectionID+".release")
			require.NoError(t, h.dindLeases().VerifyPin(ctx, record.CollectionID, pending))
			if stage != "runtime-state" {
				require.NoError(t, os.Remove(state))
			}
			owner := filepath.Join(h.ownerDirectory(id), record.ownerFile())
			if stage != "release-pin" && stage != "runtime-state" {
				require.NoError(t, os.Remove(owner))
				if stage != "owner-directory" {
					require.NoError(t, os.Remove(h.ownerDirectory(id)))
				}
			}
			metadata := filepath.Join(h.config.RootDir, "containers", id, config.SandboxMetaFile)
			switch stage {
			case "metadata-removed":
				require.NoError(t, os.Remove(metadata))
			case "last-start-pin":
				_, err := h.pinDinDOperation(ctx, record.CollectionID, nil)
				require.NoError(t, err)
			case "wrong-link":
				require.NoError(t, os.Remove(pending))
				require.NoError(t, os.WriteFile(pending, nil, 0600))
			case "different-attempt":
				require.NoError(t, h.sandboxManager.PersistMetadata(id, &runtime.SandboxMetadata{ID: id, RuntimeHandler: "runsc"}))
			case "retry":
				handler.fail = true // completed runtime teardown must not run twice
				require.NoError(t, h.deleteSandboxRuntime(ctx, id))
				require.NoFileExists(t, pending)
			}
			h.sandboxManager.Stop()
			err = h.recoverPendingDinDStarts(ctx)
			if stage == "wrong-link" || stage == "runtime-state" || stage == "different-attempt" {
				require.Error(t, err)
				require.FileExists(t, pending)
				require.FileExists(t, metadata)
				return
			}
			require.NoError(t, err)
			require.NoError(t, h.recoverPendingDinDStarts(ctx))
			require.NoFileExists(t, pending)
			require.NoFileExists(t, metadata)
			require.NoFileExists(t, filepath.Join(h.config.RootDir, "containers", id, config.SandboxSpecFile))
			require.NoDirExists(t, h.ownerDirectory(id))
			h.sandboxManager, err = sandbox.NewManager(h.config.RootDir, h.serviceHandler, make(chan bool, 10), nil, 10)
			require.NoError(t, err)
			defer h.sandboxManager.Stop()
			require.NoError(t, h.deleteSandboxRuntime(ctx, id))
			require.NoError(t, h.deleteSandboxRuntime(ctx, id))
		})
	}
}
