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

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/internal/firecrackerproto"
	"golang.org/x/sys/unix"
)

func TestSandboxInitCommandCreatesContainerNamespaces(t *testing.T) {
	configReader, configWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer configReader.Close()
	defer configWriter.Close()
	statusReader, statusWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer statusReader.Close()
	defer statusWriter.Close()

	command := sandboxInitCommand(configReader, statusWriter)
	wantFlags := uintptr(
		unix.CLONE_NEWNS |
			unix.CLONE_NEWPID |
			unix.CLONE_NEWUTS |
			unix.CLONE_NEWIPC,
	)
	if command.Path != "/init" ||
		strings.Join(command.Args, " ") != "/init "+sandboxInitMode {
		t.Fatalf("sandbox init command = %q %q", command.Path, command.Args)
	}
	if command.SysProcAttr.Cloneflags != wantFlags {
		t.Fatalf(
			"sandbox clone flags = %#x, want %#x",
			command.SysProcAttr.Cloneflags,
			wantFlags,
		)
	}
	if command.SysProcAttr.Chroot != "" {
		t.Fatalf("agent started sandbox init in chroot %q", command.SysProcAttr.Chroot)
	}
	if command.SysProcAttr.Pdeathsig != 0 {
		t.Fatalf("sandbox init parent death signal = %v", command.SysProcAttr.Pdeathsig)
	}
}

func TestJoinSandboxNamespaces(t *testing.T) {
	var calls []string
	nextFD := 10
	ops := namespaceOperations{
		unshare: func(flags int) error {
			calls = append(calls, fmt.Sprintf("unshare:%#x", flags))
			return nil
		},
		open: func(path string, flags int, mode uint32) (int, error) {
			fd := nextFD
			nextFD++
			calls = append(calls, fmt.Sprintf("open:%s:%d", path, fd))
			return fd, nil
		},
		close: func(fd int) error {
			calls = append(calls, fmt.Sprintf("close:%d", fd))
			return nil
		},
		setns: func(fd, flag int) error {
			calls = append(calls, fmt.Sprintf("setns:%d:%#x", fd, flag))
			return nil
		},
	}
	if err := joinSandboxNamespaces(42, ops); err != nil {
		t.Fatal(err)
	}
	want := []string{
		fmt.Sprintf("unshare:%#x", unix.CLONE_FS),
		"open:/proc/42/ns/ipc:10",
		"open:/proc/42/ns/uts:11",
		"open:/proc/42/ns/mnt:12",
		"open:/proc/42/ns/pid:13",
		fmt.Sprintf("setns:10:%#x", unix.CLONE_NEWIPC),
		fmt.Sprintf("setns:11:%#x", unix.CLONE_NEWUTS),
		fmt.Sprintf("setns:12:%#x", unix.CLONE_NEWNS),
		fmt.Sprintf("setns:13:%#x", unix.CLONE_NEWPID),
		"close:10",
		"close:11",
		"close:12",
		"close:13",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("namespace calls = %q, want %q", calls, want)
	}
}

func TestSandboxExecCommandReliesOnJoinedRoot(t *testing.T) {
	command, err := sandboxCommand(firecrackerproto.ProcessSpec{
		Args: []string{"/bin/sh", "-c", "true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if command.SysProcAttr.Chroot != "" {
		t.Fatalf("exec command chroot = %q", command.SysProcAttr.Chroot)
	}
	if command.SysProcAttr.Pdeathsig != 0 {
		t.Fatalf("exec command parent death signal = %v", command.SysProcAttr.Pdeathsig)
	}
}

func TestSwitchContainerRoot(t *testing.T) {
	var calls []string
	ops := rootSwitchOperations{
		mount: func(source, target, fsType string, flags uintptr, data string) error {
			calls = append(calls, "mount:"+source+":"+target+":"+strconv.FormatUint(uint64(flags), 10))
			return nil
		},
		open: func(path string, flags int, mode uint32) (int, error) {
			calls = append(calls, "open:"+path)
			return 42, nil
		},
		close: func(fd int) error {
			calls = append(calls, "close:"+strconv.Itoa(fd))
			return nil
		},
		fchdir: func(fd int) error {
			calls = append(calls, "fchdir:"+strconv.Itoa(fd))
			return nil
		},
		chroot: func(path string) error {
			calls = append(calls, "chroot:"+path)
			return nil
		},
		chdir: func(path string) error {
			calls = append(calls, "chdir:"+path)
			return nil
		},
	}
	if err := switchContainerRoot(containerMountRoot, ops); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"mount::/:" + strconv.FormatUint(uint64(unix.MS_REC|unix.MS_PRIVATE), 10),
		"open:" + containerMountRoot,
		"mount:" + containerMountRoot + ":/:" + strconv.FormatUint(uint64(unix.MS_MOVE), 10),
		"fchdir:42",
		"chroot:.",
		"chdir:/",
		"close:42",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("root switch calls = %q, want %q", calls, want)
	}
}

func TestSwitchContainerRootStopsBeforeMoveWhenOpenFails(t *testing.T) {
	wantErr := errors.New("open failed")
	moveCalled := false
	ops := rootSwitchOperations{
		mount: func(source, target, fsType string, flags uintptr, data string) error {
			if flags == unix.MS_MOVE {
				moveCalled = true
			}
			return nil
		},
		open:   func(string, int, uint32) (int, error) { return -1, wantErr },
		close:  func(int) error { return nil },
		fchdir: func(int) error { return nil },
		chroot: func(string) error { return nil },
		chdir:  func(string) error { return nil },
	}
	err := switchContainerRoot(containerMountRoot, ops)
	if !errors.Is(err, wantErr) {
		t.Fatalf("root switch error = %v", err)
	}
	if moveCalled {
		t.Fatal("new root was moved after open failed")
	}
}

func TestContainerPathUnder(t *testing.T) {
	root := t.TempDir()
	path, err := containerPathUnder(root, "/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(root, "etc/resolv.conf") {
		t.Fatalf("container path = %q", path)
	}
	for _, invalid := range []string{"relative", "/"} {
		if _, err := containerPathUnder(root, invalid); err == nil {
			t.Fatalf("accepted target %q", invalid)
		}
	}
}

func TestEnsureContainerDirectoryRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	_, err := ensureContainerDirectoryUnder(root, "/escape/data")
	if err == nil || !strings.Contains(err.Error(), "traverses symlink") {
		t.Fatalf("symlink error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "data")); !os.IsNotExist(err) {
		t.Fatalf("created directory outside root: %v", err)
	}
}

func TestMountNativeWritableUnder(t *testing.T) {
	sourceRoot := filepath.Join(t.TempDir(), "native")
	root := t.TempDir()
	var source, target string
	var flags uintptr
	err := mountNativeWritableUnder(
		sourceRoot,
		root,
		2,
		firecrackerproto.NativeWritableMountSpec{Target: "/var/lib/docker"},
		func(gotSource, gotTarget, fsType string, gotFlags uintptr, data string) error {
			source = gotSource
			target = gotTarget
			flags = gotFlags
			if fsType != "" || data != "" {
				t.Fatalf("bind mount arguments = %q, %q", fsType, data)
			}
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if source != filepath.Join(sourceRoot, "2") ||
		target != filepath.Join(root, "var/lib/docker") ||
		flags != unix.MS_BIND {
		t.Fatalf("bind mount = %q, %q, %#x", source, target, flags)
	}
	for _, path := range []string{source, target} {
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			t.Fatalf("native writable directory %q = %+v, %v", path, info, err)
		}
	}
}

func TestMountNativeWritableUnderRejectsSymlinkTarget(t *testing.T) {
	sourceRoot := filepath.Join(t.TempDir(), "native")
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "var")); err != nil {
		t.Fatal(err)
	}
	mounted := false
	err := mountNativeWritableUnder(
		sourceRoot,
		root,
		0,
		firecrackerproto.NativeWritableMountSpec{Target: "/var/lib/docker"},
		func(string, string, string, uintptr, string) error {
			mounted = true
			return nil
		},
	)
	if err == nil || !strings.Contains(err.Error(), "traverses symlink") {
		t.Fatalf("symlink error = %v", err)
	}
	if mounted {
		t.Fatal("native writable mount was attempted for a symlink target")
	}
}

func TestPrepareContainerFileReplacesFinalSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("safe"), 0644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "etc/resolv.conf")
	if err := os.Symlink(outside, target); err != nil {
		t.Fatal(err)
	}
	resolved, err := prepareContainerFileUnder(root, "/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != target {
		t.Fatalf("resolved file = %q", resolved)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("final symlink still exists: %v", err)
	}
	data, err := os.ReadFile(outside)
	if err != nil || string(data) != "safe" {
		t.Fatalf("outside file = %q, %v", data, err)
	}
}

func TestPrepareContainerFileAtRoot(t *testing.T) {
	root := t.TempDir()
	resolved, err := prepareContainerFileUnder(root, "/entry")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != filepath.Join(root, "entry") {
		t.Fatalf("root-level file = %q", resolved)
	}
}

func TestPrepareContainerFileRejectsSymlinkParent(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	_, err := prepareContainerFileUnder(root, "/etc/resolv.conf")
	if err == nil || !strings.Contains(err.Error(), "traverses symlink") {
		t.Fatalf("symlink parent error = %v", err)
	}
}

func TestFinishExecInput(t *testing.T) {
	t.Run("pipe closes writer", func(t *testing.T) {
		writer := &recordingWriteCloser{}
		finishExecInput(writer, false)
		if !writer.closed {
			t.Fatal("pipe input was not closed")
		}
		if writer.Len() != 0 {
			t.Fatalf("pipe input = %q", writer.Bytes())
		}
	})

	t.Run("terminal sends EOF without closing master", func(t *testing.T) {
		writer := &recordingWriteCloser{}
		finishExecInput(writer, true)
		if writer.closed {
			t.Fatal("terminal master was closed")
		}
		if !bytes.Equal(writer.Bytes(), []byte{4}) {
			t.Fatalf("terminal input = %v", writer.Bytes())
		}
	})
}

func TestFirecrackerTmpfsParameters(t *testing.T) {
	flags, data, err := firecrackerTmpfsParameters([]string{
		"rw", "nosuid", "nodev", "noexec", "size=1m", "mode=0750",
	})
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.MS_NOSUID == 0 ||
		flags&unix.MS_NODEV == 0 ||
		flags&unix.MS_NOEXEC == 0 ||
		flags&unix.MS_RDONLY != 0 {
		t.Fatalf("tmpfs flags = %#x", flags)
	}
	if data != "size=1m,mode=0750" {
		t.Fatalf("tmpfs data = %q", data)
	}
	if _, _, err := firecrackerTmpfsParameters([]string{"bind"}); err == nil {
		t.Fatal("accepted unsafe tmpfs option")
	}
}

func TestSharedVirtioFSDirectory(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "mounts", "0001")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	resolved, err := sharedVirtioFSDirectoryUnder(root, "mounts/0001")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != nested {
		t.Fatalf("resolved virtio-fs directory = %q, want %q", resolved, nested)
	}
	for _, invalid := range []string{"", ".", "..", "../escape", "/absolute"} {
		if _, err := sharedVirtioFSDirectoryUnder(root, invalid); err == nil {
			t.Fatalf("accepted virtio-fs source %q", invalid)
		}
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := sharedVirtioFSDirectoryUnder(root, "escape/subdir"); err == nil ||
		!strings.Contains(err.Error(), "traverses symlink") {
		t.Fatalf("symlink virtio-fs source error = %v", err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("data"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := sharedVirtioFSDirectoryUnder(root, "file"); err == nil ||
		!strings.Contains(err.Error(), "non-directory") {
		t.Fatalf("file virtio-fs source error = %v", err)
	}
}

func checkpointTestProcess(environment []string) firecrackerproto.ProcessSpec {
	return firecrackerproto.ProcessSpec{
		UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Env: environment,
	}
}

func checkCheckpointFileOwner(t *testing.T, path string, uid, gid uint32) {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Uid != uid || stat.Gid != gid || stat.Mode&0777 != 0600 {
		t.Fatalf("%s owner/mode = %d:%d/%o, want %d:%d/600", path, stat.Uid, stat.Gid, stat.Mode&0777, uid, gid)
	}
}

func TestCheckpointHandoff(t *testing.T) {
	root := t.TempDir()
	environment := []string{
		"RUNTIME_ID=source",
		"YR_SEED_FILE=/untrusted",
		"YR_ENV_FILE=/untrusted",
	}
	handoff, err := prepareCheckpointHandoff(root, checkpointTestProcess(environment))
	if err != nil {
		t.Fatal(err)
	}
	defer handoff.close()
	checkCheckpointFileOwner(t, handoff.fifoPath, handoff.uid, handoff.gid)
	checkCheckpointFileOwner(t, handoff.environmentPath, handoff.uid, handoff.gid)
	initialEnvironment, err := os.ReadFile(handoff.environmentPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range environment {
		if !bytes.Contains(initialEnvironment, []byte(entry+"\x00")) {
			t.Fatalf("initial environment = %q, missing %q", initialEnvironment, entry)
		}
	}

	for _, outcome := range []string{"resume", "error", "resume", "resume"} {
		if err := handoff.signal(outcome); err != nil {
			t.Fatalf("signal without reader: %v", err)
		}
	}

	for _, outcome := range []string{"resume", "restore"} {
		result := make(chan struct {
			value string
			err   error
		}, 1)
		go func() {
			data, err := os.ReadFile(handoff.fifoPath)
			result <- struct {
				value string
				err   error
			}{string(data), err}
		}()
		waitForCheckpointReader(t, handoff)
		if err := handoff.signal(outcome); err != nil {
			t.Fatal(err)
		}
		select {
		case read := <-result:
			checkCheckpointFileOwner(t, handoff.fifoPath, handoff.uid, handoff.gid)
			want := outcome + "\n"
			if read.err != nil || read.value != want {
				t.Fatalf("handoff = %q, %v, want %q", read.value, read.err, want)
			}
		case <-time.After(time.Second):
			t.Fatal("checkpoint handoff timed out")
		}
	}

	if err := handoff.writeEnvironment(
		[]string{"RUNTIME_ID=restore"},
	); err != nil {
		t.Fatal(err)
	}
	checkCheckpointFileOwner(t, handoff.environmentPath, handoff.uid, handoff.gid)
	data, err := os.ReadFile(handoff.environmentPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("RUNTIME_ID=restore\x00")) ||
		bytes.Contains(data, []byte("RUNTIME_ID=source")) {
		t.Fatalf("restored environment = %q", data)
	}
}

func TestCheckpointHandoffDeliversRestoreAfterReaderReopens(t *testing.T) {
	handoff, err := prepareCheckpointHandoff(t.TempDir(), checkpointTestProcess(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer handoff.close()

	type readResult struct {
		value string
		err   error
	}
	read := func() <-chan readResult {
		result := make(chan readResult, 1)
		go func() {
			data, err := os.ReadFile(handoff.fifoPath)
			result <- readResult{value: string(data), err: err}
		}()
		return result
	}

	result := read()
	waitForCheckpointReader(t, handoff)
	if err := handoff.signal("resume"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-result:
		if got.err != nil || got.value != "resume\n" {
			t.Fatalf("initial handoff = %q, %v", got.value, got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("initial handoff timed out")
	}

	if err := handoff.signal("restore"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-read():
		if got.err != nil || got.value != "restore\n" {
			t.Fatalf("pending restore handoff = %q, %v", got.value, got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("restore was not delivered after the FIFO reader reopened")
	}
}

func TestCheckpointHandoffRecreatesRemovedFIFO(t *testing.T) {
	handoff, err := prepareCheckpointHandoff(t.TempDir(), checkpointTestProcess(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer handoff.close()
	if err := os.Remove(handoff.fifoPath); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(time.Second)
	for {
		info, statErr := os.Stat(handoff.fifoPath)
		if statErr == nil && info.Mode()&os.ModeNamedPipe != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("checkpoint FIFO was not recreated: %v", statErr)
		}
		time.Sleep(time.Millisecond)
	}
	result := make(chan struct {
		value string
		err   error
	}, 1)
	go func() {
		data, err := os.ReadFile(handoff.fifoPath)
		result <- struct {
			value string
			err   error
		}{value: string(data), err: err}
	}()
	waitForCheckpointReader(t, handoff)
	if err := handoff.signal("resume"); err != nil {
		t.Fatal(err)
	}
	select {
	case read := <-result:
		if read.err != nil || read.value != "resume\n" {
			t.Fatalf("recreated checkpoint handoff = %q, %v", read.value, read.err)
		}
	case <-time.After(time.Second):
		t.Fatal("recreated checkpoint handoff timed out")
	}
}

func TestCheckpointHandoffCloseWithoutReader(t *testing.T) {
	handoff, err := prepareCheckpointHandoff(t.TempDir(), checkpointTestProcess(nil))
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		handoff.close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("checkpoint handoff close blocked without a reader")
	}
	if err := handoff.signal("resume"); err != nil {
		t.Fatalf("signal closed handoff: %v", err)
	}
}

func waitForCheckpointReader(t *testing.T, handoff *checkpointHandoff) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		handoff.mu.Lock()
		ready := handoff.reader != nil
		handoff.mu.Unlock()
		if ready {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("checkpoint handoff reader did not register")
}

func TestCheckpointClockFailureKeepsNextFIFOBlocked(t *testing.T) {
	handoff, err := prepareCheckpointHandoff(t.TempDir(), checkpointTestProcess(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer handoff.close()
	state.mu.Lock()
	previous := state.handoff
	state.handoff = handoff
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		state.handoff = previous
		state.mu.Unlock()
	}()

	type readResult struct {
		data string
		err  error
	}
	openReader := func() <-chan readResult {
		result := make(chan readResult, 1)
		go func() {
			data, err := os.ReadFile(handoff.fifoPath)
			result <- readResult{string(data), err}
		}()
		waitForCheckpointReader(t, handoff)
		return result
	}
	readResume := func(result <-chan readResult) {
		t.Helper()
		select {
		case read := <-result:
			if read.err != nil || read.data != "resume\n" {
				t.Fatalf("FIFO outcome = %q, %v", read.data, read.err)
			}
		case <-time.After(time.Second):
			t.Fatal("checkpoint FIFO release timed out")
		}
	}
	resume := firecrackerproto.CheckpointRequest{Outcome: "resume", HostTimeUnixNano: 1}
	first := openReader()
	if err := releaseCheckpointWithClock(resume, func(int64) error { return nil }); err != nil {
		t.Fatal(err)
	}
	readResume(first)
	next := openReader()
	denied := errors.New("clock update denied")
	if err := releaseCheckpointWithClock(resume, func(int64) error { return denied }); !errors.Is(err, denied) {
		t.Fatalf("clock update error = %v", err)
	}
	handoff.mu.Lock()
	stillWaiting := handoff.reader != nil
	handoff.mu.Unlock()
	if !stillWaiting {
		t.Fatal("failed clock update released the next FIFO generation")
	}
	select {
	case read := <-next:
		t.Fatalf("next FIFO completed before a successful release: %+v", read)
	default:
	}
	if err := releaseCheckpointWithClock(resume, func(int64) error { return nil }); err != nil {
		t.Fatal(err)
	}
	readResume(next)
}

type recordingWriteCloser struct {
	bytes.Buffer
	closed bool
}

func (w *recordingWriteCloser) Close() error {
	w.closed = true
	return nil
}

func TestCheckpointClockBeforeHandoff(t *testing.T) {
	for _, outcome := range []string{"resume", "restore", "error"} {
		t.Run(outcome, func(t *testing.T) {
			result := make(chan string, 1)
			handoff := &checkpointHandoff{
				reader:          result,
				environmentPath: filepath.Join(t.TempDir(), "environment"),
				uid:             uint32(os.Geteuid()),
				gid:             uint32(os.Getegid()),
			}
			previous := state.handoff
			state.handoff = handoff
			defer func() { state.handoff = previous }()
			const stamp = int64(1793514804267548000)
			called := false
			err := releaseCheckpointWithClock(firecrackerproto.CheckpointRequest{Outcome: outcome, HostTimeUnixNano: stamp}, func(actual int64) error {
				if actual != stamp {
					t.Fatalf("clock timestamp = %d", actual)
				}
				if len(result) != 0 {
					t.Fatal("workload released before clock correction")
				}
				called = true
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !called {
				t.Fatal("guest clock not synchronized")
			}
			if outcome == "restore" {
				checkCheckpointFileOwner(t, handoff.environmentPath, handoff.uid, handoff.gid)
			}
			select {
			case actual := <-result:
				if actual != outcome {
					t.Fatalf("outcome = %q", actual)
				}
			default:
				t.Fatal("handoff not released")
			}
		})
	}
}

func TestCheckpointClockFailureKeepsHandoffBlocked(t *testing.T) {
	result := make(chan string, 1)
	previous := state.handoff
	state.handoff = &checkpointHandoff{reader: result}
	defer func() { state.handoff = previous }()
	denied := errors.New("clock permission denied")
	err := releaseCheckpointWithClock(firecrackerproto.CheckpointRequest{Outcome: "restore", HostTimeUnixNano: 1}, func(int64) error { return denied })
	if !errors.Is(err, denied) {
		t.Fatalf("error = %v", err)
	}
	if len(result) != 0 {
		t.Fatal("failed clock correction released workload")
	}
	for _, stamp := range []int64{0, -1} {
		err := releaseCheckpointWithClock(firecrackerproto.CheckpointRequest{Outcome: "restore", HostTimeUnixNano: stamp}, func(int64) error { t.Fatal("invalid timestamp reached clock syscall"); return nil })
		if err == nil {
			t.Fatalf("invalid timestamp %d accepted", stamp)
		}
	}
}

func TestShutdownGuest(t *testing.T) {
	for _, tc := range []struct {
		name               string
		resetErr, powerErr error
		want               []int
	}{
		{"reset", nil, nil, []int{unix.LINUX_REBOOT_CMD_RESTART}},
		{"fallback", unix.EINVAL, nil, []int{unix.LINUX_REBOOT_CMD_RESTART, unix.LINUX_REBOOT_CMD_POWER_OFF}},
		{"both fail", unix.EINVAL, unix.EPERM, []int{unix.LINUX_REBOOT_CMD_RESTART, unix.LINUX_REBOOT_CMD_POWER_OFF}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []int
			syncs := 0
			err := shutdownGuest(func() { syncs++ }, func(cmd int) error {
				if syncs != 1 {
					t.Fatalf("sync count before reboot = %d", syncs)
				}
				calls = append(calls, cmd)
				if cmd == unix.LINUX_REBOOT_CMD_RESTART {
					return tc.resetErr
				}
				return tc.powerErr
			})
			if !slices.Equal(calls, tc.want) || err != tc.powerErr || syncs != 1 {
				t.Fatalf("sync=%d calls=%v error=%v", syncs, calls, err)
			}
		})
	}
}
