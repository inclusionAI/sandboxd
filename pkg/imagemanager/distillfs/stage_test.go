// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package distillfs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type failingBlobClient struct {
	mockNydusClient
	calls int
}

func (c *failingBlobClient) StageNydusBlobs(context.Context, string, string, string) error {
	c.calls++
	return errors.New("blob unavailable")
}

func TestSupportsDerivedNydusDoesNotAcquireDaemon(t *testing.T) {
	d := &Daemon{requireStaged: true, expiredAt: 42}
	d.mountFailed.Store(true)
	mgr := &manager{stageNydusBlobs: true, daemons: map[string]*Daemon{"lazy": d}}
	if !SupportsDerivedNydus(nil, "missing") || !SupportsDerivedNydus(mgr, "missing") {
		t.Fatal("new daemon was rejected")
	}
	if SupportsDerivedNydus(mgr, "lazy") || !d.mountFailed.Load() || d.expiredAt != 42 {
		t.Fatal("incompatible daemon accepted or its pending cleanup changed")
	}
}

func TestStagedNydusNeverRepairsLiveBackend(t *testing.T) {
	client := &failingBlobClient{}
	d := &Daemon{
		ctx: t.Context(), meta: DaemonMeta{SourceType: "nydus", MountPoint: t.TempDir()},
		config:      &BackendConfig{BackendType: "localfs"},
		nydusClient: client, isAliveFunc: func() bool { return true },
	}
	d.setState(DaemonStateRunning)
	if err := d.MountContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.setState(DaemonStateStopped)
	if err := d.MountContext(t.Context()); err == nil || !strings.Contains(err.Error(), "active mount") {
		t.Fatalf("ambiguous ownership did not prevent staging: %v", err)
	}
	if client.calls != 0 || d.userStopped.Load() {
		t.Fatal("mount attempt re-staged or stopped a live backend")
	}
}

func TestDerivedNydusStaging(t *testing.T) {
	client := &failingBlobClient{}
	mgr := &manager{
		root: t.TempDir(), ctx: t.Context(), nydusClient: client,
		nydusCfgTemplate: BackendConfig{BackendType: "registry", Registry: &RegistryConfig{
			Auth: "secret", RegistryToken: "secret", Proxy: &ProxyConfig{Url: "http://secret@127.0.0.1:1"},
		}},
		daemons: map[string]*Daemon{}, recovered: map[string]bool{},
	}
	if err := os.Mkdir(filepath.Join(mgr.root, "daemon_configs"), 0700); err != nil {
		t.Fatal(err)
	}
	create := func(id string, derived bool) *Daemon {
		t.Helper()
		d, err := mgr.setupNydusDaemon(&DaemonCreateOpt{
			ID: id, ImageURL: "localhost/test/image@sha256:" + strings.Repeat("a", 64), DerivedNydus: derived,
		})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	lazy := create("lazy", true)
	if lazy.stagedNydus() || !lazy.SupportsDerivedNydus() || !slices.Contains(lazy.buildMountArgs(), "--cache-dir") {
		t.Fatal("staging must be opt-in")
	}
	mgr.stageNydusBlobs = true
	direct := create("direct", false)
	if direct.stagedNydus() || direct.SupportsDerivedNydus() {
		t.Fatal("explicit lazy mounts must stay lazy and cannot satisfy a strict derived request")
	}
	d := create("derived", true)
	if !d.SupportsDerivedNydus() || slices.Contains(d.buildMountArgs(), "--cache-dir") {
		t.Fatal("strict mount must serve verified local files directly")
	}
	if err := d.MountContext(t.Context()); err == nil || client.calls != 1 {
		t.Fatalf("mount ignored staging failure: calls=%d err=%v", client.calls, err)
	}
	for _, path := range []string{d.meta.CfgPath, d.savedPath} {
		data, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(data), "secret") {
			t.Fatalf("unsafe or missing saved config: %v", err)
		}
	}
	// Simulate a restart with the option now disabled. The old mount must
	// still use the local backend and verify staged files on every restart.
	mgr.stageNydusBlobs = false
	if err := mgr.loadExistedDaemons(); err != nil {
		t.Fatal(err)
	}
	recovered := mgr.daemons["derived"]
	if recovered == nil || !recovered.stagedNydus() ||
		recovered.config.LocalFS.Dir != filepath.Join(d.meta.DaemonDir, "blobs") {
		t.Fatal("recovery lost localfs backend")
	}
	if err := recovered.MountContext(t.Context()); err == nil || client.calls != 2 {
		t.Fatalf("recovery bypassed staging: calls=%d err=%v", client.calls, err)
	}
	if err := os.Mkdir(recovered.config.LocalFS.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	mgr.cleanupDaemonResources(recovered)
	if _, err := os.Stat(recovered.config.LocalFS.Dir); !os.IsNotExist(err) {
		t.Fatalf("daemon cleanup left staged blobs: %v", err)
	}
}
