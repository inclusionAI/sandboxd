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

package runsc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestListJSONIncludesPersistedCreationTime(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte(`#!/bin/sh
printf '%s\n' '[{"id":"sandbox-1","pid":42,"status":"running","bundle":"/bundle"},{"id":"gone","status":"stopped"}]'
`), 0755); err != nil {
		t.Fatal(err)
	}
	client := NewClient(binary, dir)
	const created = "2026-11-09T09:03:00.123456789+08:00"
	if err := os.WriteFile(client.stateFilePath("sandbox-1"), []byte(`{"id":"sandbox-1","createdAt":"`+created+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := client.ListJSON(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var states []map[string]any
	if err := json.Unmarshal(output, &states); err != nil {
		t.Fatal(err)
	}
	if len(states) != 2 || states[0]["created"] != created || states[0]["bundle"] != "/bundle" {
		t.Fatalf("missing creation time or lost OCI fields: %s", output)
	}
	if states[1]["created"] != nil {
		t.Fatalf("invented a creation time for a concurrently deleted container: %s", output)
	}
}

func TestListJSONKeepsOmittedContainersUnknown(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf '%s\\n' \"$RUNSC_TEST_LIST\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	client := NewClient(binary, dir)
	const omitted = "worker_1+2.3-4"
	path := filepath.Join(dir, omitted+"_sandbox:parent.state")
	for _, name := range []string{path, path + ".tmp", path + ".lock", filepath.Join(dir, "unrelated.state")} {
		if err := os.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(output string) []map[string]any {
		t.Helper()
		t.Setenv("RUNSC_TEST_LIST", output)
		buf, err := client.ListJSON(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var rows []map[string]any
		if err := json.Unmarshal(buf, &rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	checkUnknown := func(row map[string]any) {
		t.Helper()
		if row["id"] != omitted || row["status"] != "unknown" || row["pid"] != float64(-1) || row["created"] != nil {
			t.Fatalf("unexpected omitted container state: %v", row)
		}
	}
	rows := read(`[{"id":"healthy","status":"running","pid":42,"bundle":"/bundle"}]`)
	if len(rows) != 2 || rows[0]["pid"] != float64(42) || rows[0]["bundle"] != "/bundle" {
		t.Fatalf("incomplete mixed inventory: %v", rows)
	}
	checkUnknown(rows[1])
	rows = read("null") // runsc emits null when it cannot load any record.
	if len(rows) != 1 {
		t.Fatalf("missing native record in empty JSON inventory: %v", rows)
	}
	checkUnknown(rows[0])
	rows = read(`[{"id":"` + omitted + `","status":"running","pid":43}]`)
	if len(rows) != 1 || rows[0]["status"] != "running" || rows[0]["pid"] != float64(43) {
		t.Fatalf("lost recovered runtime state: %v", rows)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if rows = read("null"); len(rows) != 0 {
		t.Fatalf("removed container reported by stale temporary files: %v", rows)
	}
}

func TestListJSONRequiresReadableStateDirectory(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho null\n"), 0755); err != nil {
		t.Fatal(err)
	}
	_, err := NewClient(binary, binary).ListJSON(t.Context())
	if !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("expected state directory diagnostic, got %v", err)
	}
}

func TestListJSONReportsBoundedBackendDiagnostic(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte(`#!/bin/sh
printf '%05000d\nowner inventory offline\n' 0 >&2
exit 75
`), 0755); err != nil {
		t.Fatal(err)
	}
	_, err := NewClient(binary, dir).ListJSON(t.Context())
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 75 || !strings.HasSuffix(err.Error(), "owner inventory offline") || len(err.Error()) > 4200 {
		t.Fatalf("unexpected inventory diagnostic: %v", err)
	}
}

func TestCreateUsesExactDebugLogPath(t *testing.T) {
	tempDir := t.TempDir()
	argsFile := filepath.Join(tempDir, "args")
	binary := filepath.Join(tempDir, "runsc")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RUNSC_TEST_ARGS\"\n"
	if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
		t.Fatalf("write fake runsc: %v", err)
	}
	t.Setenv("RUNSC_TEST_ARGS", argsFile)

	debugLogPath := filepath.Join(tempDir, "logs", "runsc.log")
	client := NewClientWithOptions(binary, filepath.Join(tempDir, "root"), Options{
		ExtraArgs:    []string{"--net-raw=true", "--allow-packet-socket-write=true"},
		DebugLogPath: debugLogPath,
		FilestoreDir: filepath.Join(tempDir, "filestore"),
	})
	if err := client.Create(context.Background(), StartArgs{
		ID:         "sandbox-id",
		BundleDir:  filepath.Join(tempDir, "bundle"),
		UserStdout: filepath.Join(tempDir, "stdout"),
		UserStderr: filepath.Join(tempDir, "stderr"),
	}); err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read fake runsc arguments: %v", err)
	}
	args := strings.Split(strings.TrimSpace(string(data)), "\n")
	for _, flag := range client.Options.ExtraArgs {
		if index := slices.Index(args, flag); index < 0 || index >= slices.Index(args, "create") {
			t.Fatalf("extra flag %q must precede create: %q", flag, args)
		}
	}
	want := "-debug-log=" + debugLogPath
	for _, arg := range args {
		if arg == want {
			return
		}
	}
	t.Fatalf("runsc arguments %q do not contain %q", args, want)
}

func TestDeleteDeadlineWithInheritedOutputPipe(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	// The direct child is killed on deadline, but a short-lived grandchild
	// keeps the output pipe open. WaitDelay must bound CombinedOutput too.
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nsleep 4 &\nwait\n"), 0755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := NewClient(binary, dir).Delete(ctx, "sbox-hung-delete", true)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Delete error=%v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Delete blocked on inherited pipe for %s", elapsed)
	}
}

func TestCheckpointAndCreateDeadlineWithInheritedOutputPipe(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nsleep 4 &\nwait\n"), 0755); err != nil {
		t.Fatal(err)
	}
	client := NewClientWithOptions(binary, dir, Options{FilestoreDir: filepath.Join(dir, "filestore")})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := client.Checkpoint(ctx, "sbox-hung-checkpoint", filepath.Join(dir, "ckpt"), false, false)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Checkpoint error=%v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Checkpoint blocked on inherited pipe for %s", elapsed)
	}

	createCtx, cancelCreate := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelCreate()
	start = time.Now()
	err = client.Create(createCtx, StartArgs{
		ID:         "sbox-hung-create",
		BundleDir:  filepath.Join(dir, "bundle"),
		UserStdout: filepath.Join(dir, "stdout"),
		UserStderr: filepath.Join(dir, "stderr"),
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Create error=%v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Create blocked on inherited pipe for %s", elapsed)
	}
}

func TestExtraArgs(t *testing.T) {
	for _, args := range [][]string{nil, {}, {"--net-raw=false", "--allow-packet-socket-write=true"}} {
		if err := validateExtraArgs(args); err != nil {
			t.Fatal(err)
		}
		client := NewClientWithOptions("runsc", "/run/runsc", Options{ExtraArgs: args})
		want := args
		if want == nil {
			want = []string{"--net-raw=true"}
		}
		if !slices.Equal(client.Options.ExtraArgs, want) {
			t.Fatalf("extra args = %v, want %v", client.Options.ExtraArgs, want)
		}
	}
	for _, arg := range []string{"", "--", "--log", "--log-format", "--net-raw", "--allow-packet-socket-write", "create", "true", "--root=/other", "--network=host", "--platform=kvm", "--overlay2=none", "--ignore-cgroups=true", "--debug-log=/other", "--bundle=/other"} {
		if err := validateExtraArgs([]string{arg}); err == nil {
			t.Errorf("accepted invalid extra arg %q", arg)
		}
	}
}

func TestCreateUsesFileBackedRootOverlay(t *testing.T) {
	tempDir := t.TempDir()
	argsFile := filepath.Join(tempDir, "args")
	binary := filepath.Join(tempDir, "runsc")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RUNSC_TEST_ARGS\"\n"
	if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
		t.Fatalf("write fake runsc: %v", err)
	}
	t.Setenv("RUNSC_TEST_ARGS", argsFile)

	filestoreDir := filepath.Join(tempDir, "filestore")
	client := NewClientWithOptions(binary, filepath.Join(tempDir, "root"), Options{
		FilestoreDir:     filestoreDir,
		OverlayTmpfsSize: "10G",
	})
	if err := client.Create(context.Background(), StartArgs{
		ID:         "sandbox-storage",
		BundleDir:  filepath.Join(tempDir, "bundle"),
		UserStdout: filepath.Join(tempDir, "stdout"),
		UserStderr: filepath.Join(tempDir, "stderr"),
	}); err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read fake runsc arguments: %v", err)
	}
	want := "--overlay2=root:dir=" + filestoreDir + ",size=10G\n"
	if !strings.Contains(string(data), want) {
		t.Fatalf("runsc arguments %q do not contain %q", string(data), want)
	}
}

func TestCreateRejectsMissingFilestore(t *testing.T) {
	client := NewClientWithOptions("/usr/local/bin/runsc", t.TempDir(), Options{})
	err := client.Create(context.Background(), StartArgs{
		ID:        "sandbox-storage",
		BundleDir: t.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), "filestore directory is empty") {
		t.Fatalf("Create() error = %v, want missing filestore error", err)
	}
}

func TestGlobalArgsIncludePlatform(t *testing.T) {
	client := NewClientWithOptions("/usr/local/bin/runsc", "/run/runsc", Options{
		Platform: "kvm",
	})
	args := client.globalArgs()
	if got := strings.Join(args, " "); got != "--root /run/runsc --platform=kvm" {
		t.Fatalf("global args = %q", got)
	}
}

func TestGlobalArgsIgnoreCgroups(t *testing.T) {
	client := NewClientWithOptions("/usr/local/bin/runsc", "/run/runsc", Options{
		IgnoreCgroups: true,
	})
	args := client.globalArgs()
	if got := strings.Join(args, " "); got != "--root /run/runsc --ignore-cgroups" {
		t.Fatalf("global args = %q", got)
	}
}

func TestCreateUsesPerSandboxRootOverlay(t *testing.T) {
	tempDir := t.TempDir()
	argsFile := filepath.Join(tempDir, "args")
	binary := filepath.Join(tempDir, "runsc")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RUNSC_TEST_ARGS\"\n"
	if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
		t.Fatalf("write fake runsc: %v", err)
	}
	t.Setenv("RUNSC_TEST_ARGS", argsFile)

	client := NewClientWithOptions(binary, filepath.Join(tempDir, "root"), Options{
		FilestoreDir:     filepath.Join(tempDir, "filestore"),
		OverlayTmpfsSize: "10G",
	})
	wantOverlay := "root:dir=/var/lib/sandboxd/filestore,size=1073741824"
	if err := client.Create(context.Background(), StartArgs{
		ID:          "sandbox-storage",
		BundleDir:   filepath.Join(tempDir, "bundle"),
		UserStdout:  filepath.Join(tempDir, "stdout"),
		UserStderr:  filepath.Join(tempDir, "stderr"),
		RootOverlay: wantOverlay,
	}); err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read fake runsc arguments: %v", err)
	}
	if !strings.Contains(string(data), "--overlay2="+wantOverlay+"\n") {
		t.Fatalf("runsc arguments %q do not contain per-sandbox overlay %q", string(data), wantOverlay)
	}
}

func TestOpenPlatformDeviceForKVM(t *testing.T) {
	devicePath := filepath.Join(t.TempDir(), "kvm")
	if err := os.WriteFile(devicePath, []byte("device"), 0600); err != nil {
		t.Fatal(err)
	}
	client := NewClientWithOptions("/usr/local/bin/runsc", t.TempDir(), Options{
		Platform:           "kvm",
		PlatformDevicePath: devicePath,
	})

	device, err := client.openPlatformDevice()
	if err != nil {
		t.Fatal(err)
	}
	if device == nil {
		t.Fatal("openPlatformDevice() returned nil for kvm")
	}
	defer device.Close()
	if got := device.Name(); got != devicePath {
		t.Fatalf("device path = %q, want %q", got, devicePath)
	}
}

func TestOpenPlatformDeviceSkipsSystrap(t *testing.T) {
	client := NewClientWithOptions("/usr/local/bin/runsc", t.TempDir(), Options{
		Platform:           "systrap",
		PlatformDevicePath: filepath.Join(t.TempDir(), "missing"),
	})

	device, err := client.openPlatformDevice()
	if err != nil {
		t.Fatal(err)
	}
	if device != nil {
		device.Close()
		t.Fatal("openPlatformDevice() returned a device for systrap")
	}
}

func TestCheckpointArguments(t *testing.T) {
	for _, test := range []struct {
		name         string
		compress     bool
		directIO     bool
		wantDirect   bool
		leaveRunning bool
		compression  string
	}{
		{name: "raw-stop", compression: "none"},
		{name: "raw-direct-stop", directIO: true, wantDirect: true, compression: "none"},
		{name: "raw-direct-leave-running", directIO: true, wantDirect: true, leaveRunning: true, compression: "none"},
		{name: "compressed-stop", compress: true, compression: "flate-best-speed"},
		{
			name: "compressed-leave-running", compress: true, directIO: true,
			leaveRunning: true, compression: "flate-best-speed",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			tempDir := t.TempDir()
			argsFile := filepath.Join(tempDir, "args")
			binary := filepath.Join(tempDir, "runsc")
			script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RUNSC_TEST_ARGS\"\n"
			if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RUNSC_TEST_ARGS", argsFile)
			client := NewClientWithOptions(binary, filepath.Join(tempDir, "root"), Options{CheckpointDirectIO: test.directIO})
			if err := client.Checkpoint(
				context.Background(),
				"sbox-checkpoint",
				filepath.Join(tempDir, "checkpoint"),
				test.compress,
				test.leaveRunning,
			); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatal(err)
			}
			want := append(client.globalArgs(), "checkpoint", "--compression="+test.compression)
			if test.wantDirect {
				want = append(want, "--direct")
			}
			if test.leaveRunning {
				want = append(want, "--leave-running")
			}
			want = append(want, "--image-path", filepath.Join(tempDir, "checkpoint"), "sbox-checkpoint")
			if got := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"); !slices.Equal(got, want) {
				t.Fatalf("checkpoint arguments = %q, want %q", got, want)
			}
		})
	}
}

func TestCheckpointCancellationTerminatesCommand(t *testing.T) {
	tempDir := t.TempDir()
	binary := filepath.Join(tempDir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexec sleep 30\n"), 0755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := NewClient(binary, filepath.Join(tempDir, "root")).Checkpoint(
		ctx,
		"sbox-checkpoint",
		filepath.Join(tempDir, "checkpoint"),
		true,
		true,
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("checkpoint error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("checkpoint cancellation took %s", elapsed)
	}
}

func TestOpenRestoreFilesSingleFile(t *testing.T) {
	tempDir := t.TempDir()
	imagePath := filepath.Join(tempDir, "checkpoint.img")
	if err := os.WriteFile(imagePath, []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}

	files, havePagesFile, err := openRestoreFiles(imagePath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles(files)
	if havePagesFile {
		t.Fatal("HavePagesFile = true, want false")
	}
	if len(files) != 1 || files[0].Name() != imagePath {
		t.Fatalf("restore files = %v, want only %s", fileNames(files), imagePath)
	}
}

func TestOpenRestoreFilesSplitPages(t *testing.T) {
	tempDir := t.TempDir()
	paths := []string{
		filepath.Join(tempDir, "checkpoint.img"),
		filepath.Join(tempDir, checkpointPagesMetadataName),
		filepath.Join(tempDir, checkpointPagesName),
	}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte(filepath.Base(path)), 0600); err != nil {
			t.Fatal(err)
		}
	}

	files, havePagesFile, err := openRestoreFiles(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles(files)
	if !havePagesFile {
		t.Fatal("HavePagesFile = false, want true")
	}
	if got := fileNames(files); strings.Join(got, "\n") != strings.Join(paths, "\n") {
		t.Fatalf("restore files = %v, want %v", got, paths)
	}
}

func TestOpenRestoreFilesRejectsIncompletePages(t *testing.T) {
	for _, presentName := range []string{
		checkpointPagesMetadataName,
		checkpointPagesName,
	} {
		t.Run(presentName, func(t *testing.T) {
			tempDir := t.TempDir()
			imagePath := filepath.Join(tempDir, "checkpoint.img")
			if err := os.WriteFile(imagePath, []byte("state"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(tempDir, presentName), []byte("pages"), 0600); err != nil {
				t.Fatal(err)
			}

			files, havePagesFile, err := openRestoreFiles(imagePath)
			if err == nil || !strings.Contains(err.Error(), "incomplete checkpoint page files") {
				closeFiles(files)
				t.Fatalf("openRestoreFiles() error = %v, want incomplete page files", err)
			}
			if havePagesFile {
				t.Fatal("HavePagesFile = true after incomplete checkpoint")
			}
		})
	}
}

func fileNames(files []*os.File) []string {
	names := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, file.Name())
	}
	return names
}

func TestListDeadlineWithInheritedOutputPipe(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nsleep 4 &\nwait\n"), 0755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := NewClient(binary, dir).ListJSON(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ListJSON error=%v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("ListJSON blocked on inherited pipe for %s", elapsed)
	}
}

func TestMarkStateRunningPreservesUint64Precision(t *testing.T) {
	root := t.TempDir()
	id := "sandbox-u64"
	client := NewClient("/usr/local/bin/runsc", root)
	statePath := client.stateFilePath(id)
	const (
		pidIdentity      = "18446744073709551615"
		goferPidIdentity = "9007199254740993"
	)
	initial := `{"id":"sandbox-u64","status":"created","goferPidIdentity":` + goferPidIdentity + `,"sandbox":{"controlSocketPath":"/tmp/runsc.sock","pid":1234,"pidIdentity":` + pidIdentity + `}}`
	if err := os.WriteFile(statePath, []byte(initial), 0640); err != nil {
		t.Fatal(err)
	}

	if err := client.markStateRunning(id); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Status           string `json:"status"`
		GoferPidIdentity uint64 `json:"goferPidIdentity"`
		Sandbox          struct {
			PidIdentity uint64 `json:"pidIdentity"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Status != "running" {
		t.Fatalf("status = %q, want running", parsed.Status)
	}
	if parsed.GoferPidIdentity != 9007199254740993 {
		t.Fatalf("goferPidIdentity = %d, want 9007199254740993 (raw: %s)", parsed.GoferPidIdentity, data)
	}
	if parsed.Sandbox.PidIdentity != 18446744073709551615 {
		t.Fatalf("sandbox.pidIdentity = %d, want 18446744073709551615 (raw: %s)", parsed.Sandbox.PidIdentity, data)
	}
}

func TestClientCommandsStripSidecarBinariesDirEnv(t *testing.T) {
	dir := t.TempDir()
	envLog := filepath.Join(dir, "env.log")
	binary := filepath.Join(dir, "runsc")
	script := `#!/bin/sh
env >> "$RUNSC_TEST_ENV_LOG"
printf '%s\n' '---' >> "$RUNSC_TEST_ENV_LOG"
for arg do
  if [ "$arg" = "list" ]; then
    printf '[]\n'
  fi
done
`
	if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RUNSC_TEST_ENV_LOG", envLog)
	t.Setenv("GVISOR_SIDECAR_BINARIES_DIR", "/stale/sidecars")

	root := filepath.Join(dir, "root")
	client := NewClientWithOptions(binary, root, Options{
		FilestoreDir: filepath.Join(dir, "filestore"),
	})
	if err := client.Create(context.Background(), StartArgs{
		ID:         "sbox-env",
		BundleDir:  filepath.Join(dir, "bundle"),
		UserStdout: filepath.Join(dir, "stdout"),
		UserStderr: filepath.Join(dir, "stderr"),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := client.Checkpoint(context.Background(), "sbox-env", filepath.Join(dir, "ckpt"), false, false); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	if _, err := client.ListJSON(context.Background()); err != nil {
		t.Fatalf("ListJSON: %v", err)
	}
	if err := client.Delete(context.Background(), "sbox-env", true); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	logged, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(logged), "---\n"); got != 4 {
		t.Fatalf("expected 4 runsc invocations, got %d", got)
	}
	if strings.Contains(string(logged), gvisorSidecarBinariesDirEnvPrefix) {
		t.Fatalf("runsc command inherited GVISOR_SIDECAR_BINARIES_DIR: %s", logged)
	}
}

func TestAbsoluteRunscPathFlagIncludesForwardCompatFlags(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--boot-times-log", "--passt-binary", "--network-proxy-path"} {
		got, err := absoluteRunscPathFlag(flag, "relative/target")
		if err != nil {
			t.Fatalf("absoluteRunscPathFlag(%s): %v", flag, err)
		}
		want := filepath.Join(cwd, "relative/target")
		if got != want {
			t.Fatalf("absoluteRunscPathFlag(%s) = %q, want %q", flag, got, want)
		}
	}
}
