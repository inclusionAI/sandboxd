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
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCreateLinksAndRoutesArgsImplementsFilePayloader(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	args := &createLinksAndRoutesArgs{
		payload: filePayload{Files: []*os.File{f}},
	}
	fp, ok := any(args).(filePayloader)
	if !ok {
		t.Fatalf("createLinksAndRoutesArgs does not implement filePayloader")
	}
	if got := len(fp.filePayload()); got != 1 {
		t.Fatalf("file payload length = %d, want 1", got)
	}
}

func TestMarkStateRunningPreservesStateFields(t *testing.T) {
	root := t.TempDir()
	id := "sandbox-1"
	client := NewClient("/usr/local/bin/runsc", root)
	statePath := filepath.Join(root, id+"_sandbox:"+id+".state")
	if err := os.WriteFile(statePath, []byte(`{"id":"sandbox-1","status":"created","sandbox":{"controlSocketPath":"/tmp/runsc.sock"},"extra":{"answer":42}}`), 0640); err != nil {
		t.Fatal(err)
	}

	if err := client.markStateRunning(id); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if got := state["status"]; got != "running" {
		t.Fatalf("status = %v, want running", got)
	}
	extra, ok := state["extra"].(map[string]any)
	if !ok {
		t.Fatalf("extra field was not preserved: %#v", state["extra"])
	}
	if got := extra["answer"]; got != float64(42) {
		t.Fatalf("extra.answer = %v, want 42", got)
	}
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0640 {
		t.Fatalf("mode = %o, want 0640", got)
	}
}

type blockedTimeoutRPC struct{ done chan struct{} }

func (b *blockedTimeoutRPC) Call(string, any, any) error { <-b.done; return nil }
func (b *blockedTimeoutRPC) Close() error                { close(b.done); return nil }

func TestInternalStartRPCTimeoutPreservesDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rpc := &blockedTimeoutRPC{done: make(chan struct{})}
	err := callContextWithTimeout(ctx, rpc, contMgrRootContainerStart, nil, nil, time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("internal timeout = %v", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("parent deadline expired: %v", ctx.Err())
	}
}

func waitSocketPair(t *testing.T) (*rpcClient, net.Conn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	client := &rpcClient{fd: fds[0]}
	t.Cleanup(func() { client.Close() })
	file := os.NewFile(uintptr(fds[1]), "test-runsc")
	peer, err := net.FileConn(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return client, peer
}

func writeWaitTestState(t *testing.T, c *Client, id, socket string) {
	t.Helper()
	var state containerState
	state.ID = id
	state.Sandbox.ControlSocketPath = socket
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.stateFilePath(id), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func readWaitRequest(t *testing.T, peer net.Conn, id string) {
	t.Helper()
	var request clientCall
	if err := json.NewDecoder(peer).Decode(&request); err != nil {
		t.Fatal(err)
	}
	if request.Method != contMgrWait || request.Arg != id {
		t.Fatalf("unexpected request %+v", request)
	}
}

func TestWaitSubmittedBeforeMonitorHandoff(t *testing.T) {
	const id = "fast-exit"
	c := NewClient("/bin/true", t.TempDir())
	// A fresh connection to this pathname cannot recover the exit status.
	writeWaitTestState(t, c, id, filepath.Join(c.RootDir, "closed.sock"))
	handler := &Handler{runsc: c}
	for _, tc := range []struct {
		raw    uint32
		code   int
		normal bool
	}{
		{raw: 0, normal: true},
		{raw: 42 << 8, code: 42, normal: true},
		{raw: 137 << 8, code: 137, normal: true},
		{raw: uint32(unix.SIGKILL), code: 137},
	} {
		conn, peer := waitSocketPair(t)
		if err := c.finishStart(id, conn); err != nil {
			t.Fatal(err)
		}
		readWaitRequest(t, peer, id)
		if err := json.NewEncoder(peer).Encode(callResult{Success: true, Result: tc.raw}); err != nil {
			t.Fatal(err)
		}
		peer.Close() // the sentry has exited by the time the monitor starts
		got, err := handler.Wait(t.Context(), id)
		if err != nil || got.ExitCode != tc.code || got.ProcessExitedNormally != tc.normal {
			t.Fatalf("Wait(%#x) = %+v, %v; want code %d and normal exit %t", tc.raw, got, err, tc.code, tc.normal)
		}
	}
}

func TestWaitQueuedBeforeRestoreReplies(t *testing.T) {
	const id = "fast-restored"
	c := NewClient("/bin/true", t.TempDir())
	writeWaitTestState(t, c, id, filepath.Join(c.RootDir, "closed.sock"))
	restore, restorePeer := waitSocketPair(t)
	wait, waitPeer := waitSocketPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.restoreAndWait(ctx, id, restore, wait, &restoreOpts{}) }()
	var request clientCall
	if err := json.NewDecoder(restorePeer).Decode(&request); err != nil || request.Method != contMgrRestore {
		t.Fatalf("restore request = %v, %v", request, err)
	}
	readWaitRequest(t, waitPeer, id)
	// The guest exits and the listener disappears before Restore returns.
	if err := json.NewEncoder(waitPeer).Encode(callResult{Success: true, Result: 73 << 8}); err != nil {
		t.Fatal(err)
	}
	waitPeer.Close()
	if err := json.NewEncoder(restorePeer).Encode(callResult{Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got, err := c.Wait(ctx, id)
	if err != nil || got != 73 {
		t.Fatalf("Wait = %d, %v; want 73", got, err)
	}
}

func TestStartupWaitReattachesAfterBrokenConnection(t *testing.T) {
	const id = "restored"
	c := NewClient("/bin/true", t.TempDir())
	socket := filepath.Join(t.TempDir(), "control.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	writeWaitTestState(t, c, id, socket)
	conn, peer := waitSocketPair(t)
	if err := c.finishStart(id, conn); err != nil {
		t.Fatal(err)
	}
	readWaitRequest(t, peer, id)
	peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var code int
	var waitErr error
	done := make(chan struct{})
	go func() {
		code, waitErr = c.Wait(ctx, id)
		close(done)
	}()
	listener.(*net.UnixListener).SetDeadline(time.Now().Add(3 * time.Second))
	replacement, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	replacement.SetDeadline(time.Now().Add(3 * time.Second))
	readWaitRequest(t, replacement, id)
	if err := json.NewEncoder(replacement).Encode(callResult{Success: true, Result: 17 << 8}); err != nil {
		t.Fatal(err)
	}
	<-done
	if code != 17 || waitErr != nil {
		t.Fatalf("reattached Wait = %d, %v", code, waitErr)
	}
}

func TestStartupWaitCleanup(t *testing.T) {
	const id = "reused"
	for _, action := range []string{"failed start", "delete before wait", "canceled wait", "superseded attempt", "replacement without listener"} {
		t.Run(action, func(t *testing.T) {
			c := NewClient("/bin/true", t.TempDir())
			if action != "failed start" {
				writeWaitTestState(t, c, id, "/missing")
			}
			conn, peer := waitSocketPair(t)
			err := c.finishStart(id, conn)
			if (err != nil) != (action == "failed start") {
				t.Fatalf("finishStart = %v", err)
			}
			readWaitRequest(t, peer, id)
			switch action {
			case "delete before wait":
				c.Binary = "/bin/false"
				if err := c.Delete(t.Context(), id, true); err == nil {
					t.Fatal("expected failed deletion")
				}
				if _, ok := c.startupWaits.Load(id); !ok {
					t.Fatal("failed deletion discarded the pending wait")
				}
				c.Binary = "/bin/true"
				if err := c.Delete(t.Context(), id, true); err != nil {
					t.Fatal(err)
				}
			case "canceled wait":
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				if _, err := c.Wait(ctx, id); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("Wait = %v", err)
				}
			case "replacement without listener":
				if err := c.finishStart(id, nil); err != nil {
					t.Fatal(err)
				}
			case "superseded attempt":
				next, nextPeer := waitSocketPair(t)
				if err := c.finishStart(id, next); err != nil {
					t.Fatal(err)
				}
				readWaitRequest(t, nextPeer, id)
				if err := c.Delete(t.Context(), id, true); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("old socket still open after %s: %v", action, err)
			}
			if _, ok := c.startupWaits.Load(id); ok {
				t.Fatal("unclaimed wait survived cleanup")
			}
		})
	}
}

func TestRunscRequiresTerminalWaitStatus(t *testing.T) {
	if _, err := decodeWaitStatus(nil); err == nil {
		t.Fatal("missing status treated as success")
	}
	stopped := uint32(unix.SIGSTOP)<<8 | 0x7f
	if _, err := decodeWaitStatus(&stopped); err == nil {
		t.Fatal("job-control stop treated as exit")
	}
	status := uint32(unix.SIGTERM)
	if code, err := decodeWaitStatus(&status); err != nil || code != 143 {
		t.Fatalf("signal exit = %d, %v", code, err)
	}
}

func TestMountLossSignalUsesExactRunscState(t *testing.T) {
	const id = "sbox-job"
	c := NewClient("/bin/false", t.TempDir())
	dir, err := os.MkdirTemp("/tmp", "sbox-rpc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "control.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	writeState := func(containerID, path string) {
		t.Helper()
		var state containerState
		state.ID = containerID
		state.Sandbox.ID = containerID
		state.Sandbox.ControlSocketPath = path
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.stateFilePath(containerID), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeState(id, socket)
	// This state must never be selected, whether the exact state exists or
	// has already been removed by Delete.
	writeState(id+"-2", filepath.Join(dir, "other.sock"))

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		issued, err := c.killForMountLoss(ctx, id)
		if err == nil && !issued {
			err = errors.New("signal was not acknowledged")
		}
		done <- err
	}()
	if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	peer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var req struct {
		Method string
		Arg    struct {
			CID   string
			Signo int32
			Mode  int
		}
	}
	if err := json.NewDecoder(peer).Decode(&req); err != nil {
		t.Fatal(err)
	}
	if req.Method != contMgrSignal || req.Arg.CID != id || req.Arg.Signo != int32(unix.SIGKILL) || req.Arg.Mode != 1 {
		t.Fatalf("unexpected signal request: %+v", req)
	}
	if err := json.NewEncoder(peer).Encode(callResult{Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(c.stateFilePath(id)); err != nil {
		t.Fatal(err)
	}
	if issued, err := c.killForMountLoss(ctx, id); err != nil || issued {
		t.Fatalf("signal with only the longer ID present: issued=%t, err=%v", issued, err)
	}
}
