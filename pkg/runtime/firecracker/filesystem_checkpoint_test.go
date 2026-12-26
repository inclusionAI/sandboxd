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

package firecracker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/firecrackerproto"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestFilesystemColdStartsUseIndependentOverlays(t *testing.T) {
	input, targetA, targetB := t.TempDir(), t.TempDir(), t.TempDir()
	overlay := filepath.Join(input, firecrackerCheckpointOverlayName)
	file, err := os.Create(overlay)
	require.NoError(t, err)
	require.NoError(t, file.Truncate(firecrackerMinimumOverlay))
	require.NoError(t, file.Close())
	ctx := t.Context()
	handler := &Handler{compatDigests: &firecrackerCheckpointCompat{Backend: "kvm"}}
	compat, err := handler.filesystemCompatibility(false)
	require.NoError(t, err)
	digest, err := digestFirecrackerCheckpointComponent(ctx, firecrackerCheckpointOverlayName, overlay)
	require.NoError(t, err)
	require.NoError(t, writeCheckpointManifest(filepath.Join(input, filesystemManifestName), filesystemManifest{
		Version: 1, Compat: compat, Size: firecrackerMinimumOverlay, SHA256: digest,
	}))

	first, err := handler.restoreFilesystemOverlay(ctx, input, targetA, firecrackerMinimumOverlay, false)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(first, []byte("instance A"), 0600))
	second, err := handler.restoreFilesystemOverlay(ctx, input, targetB, firecrackerMinimumOverlay, false)
	require.NoError(t, err)
	secondDigest, err := digestFirecrackerCheckpointComponent(ctx, firecrackerCheckpointOverlayName, second)
	require.NoError(t, err)
	require.Equal(t, digest, secondDigest)

	require.NoError(t, os.Truncate(overlay, 1))
	_, err = handler.restoreFilesystemOverlay(ctx, input, t.TempDir(), firecrackerMinimumOverlay, false)
	require.Equal(t, codes.DataLoss, status.Code(err))
}

func TestFilesystemEligibilityAfterFullRestoreRequiresRestorableOverlaySize(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the Firecracker filesystem capture path requires amd64")
	}
	bundle := t.TempDir()
	overlay := filepath.Join(bundle, "restored.ext4")
	require.NoError(t, os.WriteFile(overlay, nil, 0600))
	require.NoError(t, os.Truncate(overlay, 256<<20))
	handler := &Handler{runtimeName: config.RuntimeNameFirecracker, kvmBackend: "kvm", initrdPath: "candidate", defaultDisk: 256 << 20}
	plan := &firecrackerStoragePlan{configure: firecrackerproto.ConfigureRequest{RootFSType: "erofs"}}
	spec := &runtimecore.Spec{}
	start := runtimecore.StartConfig{}
	require.True(t, handler.filesystemEligibleAfterFullRestore(plan, spec, bundle, overlay, start))
	start.WritableLayerLimitBytes = 512 << 20
	require.False(t, handler.filesystemEligibleAfterFullRestore(plan, spec, bundle, overlay, start))
}

func TestFilesystemCaptureRejectsOutputUnderSourceSocketDirectory(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the Firecracker filesystem capture path requires amd64")
	}
	handler := stackFixture(t)
	handler.runtimeName = config.RuntimeNameFirecracker
	source := firecrackerPersistedState{
		BundlePath: t.TempDir(), OverlayPath: filepath.Join(t.TempDir(), "overlay.ext4"),
		APIPath: filepath.Join(t.TempDir(), "api.sock"), FilesystemCheckpointEligible: true,
	}
	capture := filepath.Join(filepath.Dir(source.APIPath), "capture")
	err := handler.checkpointFilesystem(t.Context(), runtimecore.CheckpointConfig{Directory: capture}, nil, source)
	require.ErrorIs(t, err, runtimecore.ErrCheckpointSourceRunning)
	require.ErrorContains(t, err, "must not overlap")
	require.NoDirExists(t, capture)
}

func TestFilesystemCaptureAcknowledgments(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the Firecracker filesystem capture path requires amd64")
	}
	original := cloneFileIoctl
	cloneFileIoctl = func(_, _ *os.File) error { return syscall.EOPNOTSUPP }
	t.Cleanup(func() { cloneFileIoctl = original })

	for _, tc := range []struct {
		name, dropACK, errorText string
		wantSourceRunning        bool
		steps                    []string
	}{
		{name: "acknowledged", steps: []string{"probe", "freeze", "pause", "resume", "thaw", "persist"}},
		{name: "lost_freeze_reply", dropACK: "freeze", errorText: "freeze Firecracker writable layer",
			steps: []string{"probe", "freeze", "thaw"}},
		{name: "lost_pause_reply", dropACK: "pause", errorText: "pause Firecracker for filesystem capture",
			steps: []string{"probe", "freeze", "pause", "resume", "thaw"}},
		{name: "lost_resume_reply", dropACK: "resume", errorText: "resume Firecracker after filesystem capture",
			wantSourceRunning: true, steps: []string{"probe", "freeze", "pause", "resume", "resume", "thaw"}},
		{name: "lost_thaw_reply", dropACK: "thaw", errorText: "thaw Firecracker writable layer",
			wantSourceRunning: true, steps: []string{"probe", "freeze", "pause", "resume", "thaw", "thaw"}},
		{name: "unsupported_guest", errorText: "probe guest filesystem checkpoint support", wantSourceRunning: true,
			steps: []string{"probe"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := stackFixture(t)
			handler.runtimeName = config.RuntimeNameFirecracker
			root := t.TempDir()
			source := firecrackerPersistedState{
				APIPath: filepath.Join(root, "s", "api.sock"), VsockPath: filepath.Join(root, "s", "vsock"),
				OverlayPath: filepath.Join(root, "storage", "overlay.ext4"),
				BundlePath:  filepath.Join(root, "bundle"), FilesystemCheckpointEligible: true,
			}
			capture := filepath.Join(root, "capture")
			for _, dir := range []string{source.BundlePath, filepath.Dir(source.OverlayPath), filepath.Dir(source.APIPath), capture} {
				require.NoError(t, os.Mkdir(dir, 0700))
			}
			require.NoError(t, os.WriteFile(source.OverlayPath, []byte("guest write"), 0600))
			require.NoError(t, os.Truncate(source.OverlayPath, firecrackerMinimumOverlay))

			var mu sync.Mutex
			var steps []string
			var lost, paused, frozen bool
			record := func(step string) bool {
				mu.Lock()
				defer mu.Unlock()
				steps = append(steps, step)
				switch step {
				case "pause":
					paused = true
				case "resume":
					paused = false
				case "freeze":
					frozen = true
				case "thaw":
					frozen = false
				}
				if step == tc.dropACK && !lost {
					lost = true
					return false
				}
				return true
			}
			serveFilesystemCaptureTest(t, source, record, tc.name == "unsupported_guest")

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := handler.checkpointFilesystem(ctx, runtimecore.CheckpointConfig{
				Directory: capture, LeaveRunning: true,
				PersistFilesystem: func(ctx context.Context) error {
					record("persist")
					cloned := filepath.Join(capture, firecrackerCheckpointOverlayName)
					sourceDigest, err := digestFirecrackerCheckpointComponent(ctx, firecrackerCheckpointOverlayName, source.OverlayPath)
					require.NoError(t, err)
					copyDigest, err := digestFirecrackerCheckpointComponent(ctx, firecrackerCheckpointOverlayName, cloned)
					require.NoError(t, err)
					require.Equal(t, sourceDigest, copyDigest)
					manifest, err := os.ReadFile(filepath.Join(capture, filesystemManifestName))
					require.NoError(t, err)
					var sealed filesystemManifest
					require.NoError(t, json.Unmarshal(manifest, &sealed))
					require.Equal(t, copyDigest, sealed.SHA256)
					return nil
				},
			}, nil, source)
			if tc.errorText == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.errorText)
				require.NoFileExists(t, filepath.Join(capture, filesystemManifestName))
			}
			if tc.name == "unsupported_guest" {
				require.ErrorIs(t, err, errord.ErrNotImplemented)
			}
			if tc.wantSourceRunning {
				require.ErrorIs(t, err, runtimecore.ErrCheckpointSourceRunning)
			} else {
				require.NotErrorIs(t, err, runtimecore.ErrCheckpointSourceRunning)
			}
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tc.steps, steps)
			require.False(t, paused)
			require.False(t, frozen)
		})
	}
}

func serveFilesystemCaptureTest(t *testing.T, source firecrackerPersistedState, record func(string) bool, rejectProbe bool) {
	t.Helper()
	api, err := net.Listen("unix", source.APIPath)
	require.NoError(t, err)
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var update struct{ State string }
		err := json.NewDecoder(request.Body).Decode(&update)
		if err != nil || request.Method != http.MethodPatch || request.URL.Path != "/vm" ||
			(update.State != "Paused" && update.State != "Resumed") {
			t.Errorf("unexpected Firecracker VM request: %s %s %+v %v", request.Method, request.URL.Path, update, err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		step := "pause"
		if update.State == "Resumed" {
			step = "resume"
		}
		if !record(step) {
			connection, _, err := writer.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = connection.Close()
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	})}
	apiDone := make(chan struct{})
	t.Cleanup(func() { _ = server.Close(); <-apiDone })
	go func() {
		defer close(apiDone)
		_ = server.Serve(api)
	}()

	agent, err := net.Listen("unix", source.VsockPath)
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() { _ = agent.Close(); <-done })
	go func() {
		defer close(done)
		for {
			connection, err := agent.Accept()
			if err != nil {
				return
			}
			func() {
				defer connection.Close()
				_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
				reader := bufio.NewReader(connection)
				handshake, err := reader.ReadString('\n')
				if err != nil || handshake != fmt.Sprintf("CONNECT %d\n", firecrackerproto.AgentPort) {
					t.Errorf("unexpected guest handshake %q: %v", handshake, err)
					return
				}
				if _, err := io.WriteString(connection, "OK 123\n"); err != nil {
					t.Error(err)
					return
				}
				message, _, err := firecrackerproto.ReadMessage(reader)
				step := map[firecrackerproto.MessageType]string{
					firecrackerproto.MessageFilesystemProbe: "probe", firecrackerproto.MessageFilesystemFreeze: "freeze",
					firecrackerproto.MessageFilesystemThaw: "thaw",
				}[message]
				if err != nil || step == "" {
					t.Errorf("unexpected guest request %d: %v", message, err)
					return
				}
				if !record(step) {
					return
				}
				if err := firecrackerproto.WriteMessage(connection, firecrackerproto.MessageResponse,
					firecrackerproto.Response{OK: !(rejectProbe && step == "probe")}); err != nil {
					t.Error(err)
				}
			}()
		}
	}()
}

func TestFilesystemRestoreRejectsMismatchedInitrd(t *testing.T) {
	source, target := stackFixture(t), stackFixture(t)
	require.NoError(t, os.WriteFile(target.initrdPath, []byte("different guest initrd"), 0600))
	saved, err := source.filesystemCompatibility(false)
	require.NoError(t, err)
	input, output := t.TempDir(), t.TempDir()
	require.NoError(t, writeCheckpointManifest(filepath.Join(input, filesystemManifestName), filesystemManifest{
		Version: 1, Compat: saved, Size: firecrackerMinimumOverlay, SHA256: strings.Repeat("a", 64),
	}))
	_, err = target.restoreFilesystemOverlay(t.Context(), input, output, firecrackerMinimumOverlay, false)
	require.ErrorIs(t, err, errord.ErrFailedPrecondition)
	require.NoFileExists(t, filepath.Join(output, firecrackerCheckpointOverlayName))
}
