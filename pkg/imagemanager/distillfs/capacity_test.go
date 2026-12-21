// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package distillfs

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestChunkDBSizeValidation(t *testing.T) {
	for value, expected := range map[string]string{"": "", "8MiB": "8388608", "1GiB": "1073741824", "1048576": "1048576"} {
		actual, err := normalizeChunkDBSize(value)
		if err != nil || actual != expected {
			t.Fatalf("%q: %q, %v", value, actual, err)
		}
	}
	for _, value := range []string{"0", "-1", "1Mi", "1.5GiB", "1MB", "1048577", "1KiB", "18446744073709551615TiB"} {
		if _, err := normalizeChunkDBSize(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestChunkDBCapacityArguments(t *testing.T) {
	for _, command := range []string{"stats-chunk", "gc-chunk"} {
		want := []string{command, "--chunk-db-dir", "/cache", "--chunk-db-size", "8388608"}
		if got := chunkDBArgs(command, "/cache", "8388608"); !reflect.DeepEqual(got, want) {
			t.Fatal(got)
		}
		if got := chunkDBArgs(command, "/cache", ""); len(got) != 3 {
			t.Fatal(got)
		}
	}
	for _, source := range []string{"oss", "nydus"} {
		d := &Daemon{chunkDBSize: "8388608", meta: DaemonMeta{SourceType: source}}
		args := d.buildMountArgs()
		if strings.Join(args[len(args)-2:], " ") != "--chunk-db-size 8388608" {
			t.Fatal(args)
		}
		d.chunkDBSize = ""
		if strings.Contains(strings.Join(d.buildMountArgs(), " "), "--chunk-db-size") {
			t.Fatal("default must support old binaries")
		}
	}
}

// Run in a private mount namespace with /dev/fuse and mkfs.erofs available.
func TestChunkDBCapacityIntegration(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_DISTILLFS_INTEGRATION") != "1" {
		t.Skip("run make distillfs-test for privileged integration")
	}
	bin := os.Getenv("DISTILL_FS_BINARY")
	if bin == "" {
		t.Fatal("DISTILL_FS_BINARY must point to the distill-fs release binary")
	}
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0755); err != nil {
		t.Fatal(err)
	}
	expected := "chunk capacity integration\n"
	if err := os.WriteFile(filepath.Join(source, "hello.txt"), []byte(expected), 0644); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(root, "root.erofs")
	if output, err := exec.Command("mkfs.erofs", image, source).CombinedOutput(); err != nil {
		t.Fatalf("mkfs: %v: %s", err, output)
	}
	imageData, err := os.ReadFile(image)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, image) }))
	defer server.Close()
	// OSS forms bucket.endpoint; split 127.0.0.1 so no external DNS is needed.
	oss := BackendConfig{BackendType: "oss", Oss: &OssConfig{Scheme: "http", BucketName: "127", Endpoint: strings.TrimPrefix(server.URL, "http://127."), AccessKeyId: "test", AccessKeySecret: "test"}}
	cfg := &ManagerConfig{
		Root: filepath.Join(root, "manager"), BinPath: bin, DisableCgroup: true, ChunkDBSize: "8MiB",
		OSSCfgPath:   createTestConfigFile(t, root, "oss.json", oss),
		NydusCfgPath: createTestConfigFile(t, root, "nydus.json", BackendConfig{BackendType: "registry"}),
		OSSAuthsPath: createTestOSSAuthsFile(t, root), RegistryAuthsPath: createTestRegistryAuthsFile(t, root),
	}
	// Prepare without periodic workers so every test-owned process has a bounded lifetime.
	size, err := normalizeChunkDBSize(cfg.ChunkDBSize)
	if err != nil {
		t.Fatal(err)
	}
	mgr := &manager{maintenanceCtx: context.Background(), ctx: context.Background(), root: cfg.Root, binPath: bin, chunkDBSize: size, daemons: map[string]*Daemon{}, recovered: map[string]bool{}}
	if err := mgr.prepare(cfg.OSSCfgPath, cfg.NydusCfgPath, cfg.OSSAuthsPath, cfg.RegistryAuthsPath); err != nil {
		t.Fatal(err)
	}
	checkStats := func() {
		t.Helper()
		stats, err := mgr.checkChunkDBStats()
		if err != nil {
			t.Fatal(err)
		}
		if stats.Storage.TotalSizeBytes != 8<<20 {
			t.Fatalf("capacity: %+v", stats.Storage)
		}
	}
	checkStats()
	if err := mgr.CreateDaemon(&DaemonCreateOpt{ID: "capacity", Name: "root.erofs"}); err != nil {
		t.Fatal(err)
	}
	d := mgr.GetDaemon("capacity")
	if err := d.Mount(); err != nil {
		log, _ := os.ReadFile(d.meta.DaemonLogPath)
		t.Fatalf("mount: %v: %s", err, log)
	}
	defer func() {
		if err := d.Unmount(); err != nil {
			t.Error(err)
		}
	}()
	checkRead := func() {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(d.MountPoint(), "root.erofs"))
		if err != nil || !bytes.Equal(data, imageData) {
			t.Fatalf("read: got %d bytes, want %d: %v", len(data), len(imageData), err)
		}
	}
	checkRead()
	checkStats()
	if err := mgr.gcChunkDB(); err != nil {
		t.Fatal(err)
	}
	checkRead()
	if err := d.Unmount(); err != nil {
		t.Fatal(err)
	}
	recovered := &manager{ctx: context.Background(), root: cfg.Root, binPath: bin, chunkDBSize: size, daemons: map[string]*Daemon{}, recovered: map[string]bool{}}
	if err := recovered.loadExistedDaemons(); err != nil {
		t.Fatal(err)
	}
	d = recovered.GetDaemon("capacity")
	if d == nil || d.chunkDBSize != size {
		t.Fatal("capacity lost during recovery")
	}
	if err := d.Mount(); err != nil {
		t.Fatal(err)
	}
	checkRead()
	checkStats()
}

func TestChunkDBMaintenance(t *testing.T) {
	root := t.TempDir()
	mgr := &manager{maintenanceCtx: context.Background(), ctx: context.Background(), root: root, binPath: filepath.Join(root, "tool")}
	const tool = `#!/bin/sh
case "$1" in
  hang) (sleep 0.4; echo survived > "$3.orphan") & wait ;;
  noisy) head -c 65536 /dev/zero; echo last ;;
  broken) head -c 65536 /dev/zero; echo failure; exit 1 ;;
  stats-chunk) printf '{"storage":{"used_size_bytes":%s,"total_size_bytes":100},"chunks":{"trim_pending":%s}}' $(cat "$3") ;;
  gc-chunk)
    case "$(cat "$3")" in
      "80 false") echo "77 true" > "$3"; exit 1 ;;
      "77 true") echo "70 false" > "$3" ;;
      "85 true") exit 0 ;;
      *) exit 2 ;;
    esac ;;
esac
`
	if err := os.WriteFile(mgr.binPath, []byte(tool), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.runChunkDB("hang", 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected timeout, got %v", err)
	}
	if out, err := mgr.runChunkDB("noisy", time.Second); err != nil || len(out) != chunkDBOutputLimit || !bytes.HasSuffix(out, []byte("last\n")) {
		t.Fatalf("output length=%d, err=%v", len(out), err)
	}
	path := filepath.Join(root, "chunk_db")
	if _, err := os.Stat(path + ".orphan"); !os.IsNotExist(err) {
		t.Fatal("timeout left a running child")
	}
	if err := os.WriteFile(path, []byte("80 false"), 0600); err != nil {
		t.Fatal(err)
	}
	var schedule chunkDBSchedule
	if err := mgr.maintainChunkDB(&schedule); err == nil {
		t.Fatal("expected interrupted GC")
	}
	for range 2 {
		if err := mgr.maintainChunkDB(&schedule); err != nil {
			t.Fatal(err)
		}
	}
	if stats, err := mgr.checkChunkDBStats(); err != nil || stats.Storage.UsedSizeBytes != 70 {
		t.Fatalf("after cleanup: %v, %v", stats, err)
	}
	if _, err := mgr.runChunkDB("broken", time.Second); err == nil || !strings.Contains(err.Error(), "failure") {
		t.Fatalf("missing output tail: %v", err)
	}
	if err := os.WriteFile(path, []byte("85 true"), 0600); err != nil {
		t.Fatal(err)
	}
	for pass := 1; pass <= 3; pass++ {
		err := mgr.maintainChunkDB(&schedule)
		if (pass == 3) != (err != nil) || (err != nil && (!strings.Contains(err.Error(), "trim_pending=true") || !strings.Contains(err.Error(), "index_incomplete=false"))) {
			t.Fatalf("pass %d: %v", pass, err)
		}
	}
	for _, want := range []int{30, 60, 120, 240, 300, 300} {
		if got := schedule.retry(chunkDBInterval, errors.New("busy")); got != time.Duration(want)*time.Second {
			t.Fatalf("retry %s", got)
		}
	}
	if schedule.retry(chunkDBInterval, nil) != chunkDBInterval || schedule.retry(chunkDBInterval, context.DeadlineExceeded) != chunkDBInterval {
		t.Fatal("retry not reset")
	}
	if err := os.WriteFile(path, []byte("bad-json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.checkChunkDBStats(); err == nil || !strings.Contains(err.Error(), "bad-json") {
		t.Fatalf("invalid stats: %v", err)
	}
}

func TestStopChunkDBMaintenance(t *testing.T) {
	root := t.TempDir()
	mgr := &manager{ctx: context.Background(), root: root, binPath: filepath.Join(root, "tool")}
	if err := os.WriteFile(mgr.binPath, []byte("#!/bin/sh\necho started >> \"$3\"\nexec sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	mgr.startMaintenance(5 * time.Millisecond)
	t.Cleanup(mgr.StopMaintenance)
	log := filepath.Join(root, "chunk_db")
	deadline := time.Now().Add(3 * time.Second)
	for {
		if stat, err := os.Stat(log); err == nil && stat.Size() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not start")
		}
		time.Sleep(time.Millisecond)
	}
	mgr.StopMaintenance()
	time.Sleep(25 * time.Millisecond)
	if data, err := os.ReadFile(log); err != nil || string(data) != "started\n" || time.Now().After(deadline) || mgr.ctx.Err() != nil {
		t.Fatalf("unexpected shutdown: %q, %v", data, err)
	}
}
