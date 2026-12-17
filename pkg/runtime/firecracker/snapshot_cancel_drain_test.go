// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestSnapshotCancellationKeepsChargeUntilNativeReply(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "vmm.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	var returnedToSandbox atomic.Bool
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		// A real VMM does not stop its memory write when the HTTP peer leaves.
		<-release
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- withFirecrackerProcessInCheckpointCgroup(
			"/sandbox/owned", firecrackerCheckpointCgroup, 42,
			func() error { return newFirecrackerAPI(socket).createSnapshot(ctx, "state", "memory", "", "Full") },
			func(group string, _ int) error {
				if group == "/sandbox/owned" {
					returnedToSandbox.Store(true)
				}
				return nil
			},
			func() error { t.Error("cancellation must not terminate the source"); return nil },
		)
	}()
	<-started
	cancel()
	var early error
	earlyReturn := false
	select {
	case early = <-result:
		earlyReturn = true
	case <-time.After(50 * time.Millisecond):
	}
	if returnedToSandbox.Load() {
		t.Error("VMM moved back while the native snapshot was still writing")
	}
	if earlyReturn {
		t.Error("snapshot returned before the native action settled")
	}
	close(release)
	if !earlyReturn {
		select {
		case early = <-result:
		case <-time.After(5 * time.Second):
			t.Fatal("native completion did not release the operation")
		}
	}
	if !errors.Is(early, context.Canceled) {
		t.Fatalf("error = %v, want cancellation after native completion", early)
	}
	if !returnedToSandbox.Load() {
		t.Error("VMM did not return after native completion")
	}
}

func TestSnapshotAlreadyCanceledDoesNotDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := newFirecrackerAPI(filepath.Join(t.TempDir(), "missing.sock")).createSnapshot(ctx, "state", "memory", "", "Full")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want cancellation without dispatch", err)
	}
}

func TestSealedSnapshotCancellationCutsOnlySuccessfulDiff(t *testing.T) {
	for _, code := range []int{http.StatusNoContent, http.StatusInternalServerError} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			socket := filepath.Join(t.TempDir(), "vmm.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut || r.URL.Path != "/snapshot/create" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				cancel()
				w.WriteHeader(code)
			})}
			go func() { _ = server.Serve(listener) }()
			defer server.Close()
			api := newFirecrackerAPI(socket)
			hdr := make([]byte, 4096)
			binary.NativeEndian.PutUint32(hdr, 3)
			binary.NativeEndian.PutUint32(hdr[4:], 2)
			err = api.createSealedSnapshot(ctx, t.TempDir(), hdr, 3)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation, got %v", err)
			}
			want := uint32(3)
			if code == http.StatusNoContent {
				want++
			}
			if got := binary.NativeEndian.Uint32(hdr); got != want {
				t.Fatalf("epoch = %d, want %d", got, want)
			}
		})
	}
}
