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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/inclusionAI/sandboxd/config"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	runtimecommon "github.com/inclusionAI/sandboxd/pkg/runtime/internal/common"
)

// Recovery must preserve runtime ownership even when both variants use the
// same binary, storage layout and containers root. Fixtures are valid exited
// instances so adoption never signals or depends on a live process.
func TestRecoverInstancesPreservesBackendRuntimeOwnership(t *testing.T) {
	root := t.TempDir()
	sandboxRoot := filepath.Join(root, "containers")
	storageRoot := filepath.Join(root, "storage")
	runtimeRoot := filepath.Join(root, "runtime")
	fixtures := []struct {
		id, marker string
		malformed  bool
	}{
		{id: "sbox-kvm", marker: config.RuntimeNameFirecracker},
		{id: "sbox-pvm", marker: config.RuntimeNameFirecrackerPVM},
		{id: "sbox-legacy"},
		{id: "sbox-other", marker: config.RuntimeNameRunsc},
		{id: "sbox-malformed", malformed: true},
	}
	for _, fixture := range fixtures {
		bundle := filepath.Join(sandboxRoot, fixture.id)
		runtimeDir := (&Handler{runtimeRoot: runtimeRoot}).runtimeDirectory(fixture.id)
		if err := os.MkdirAll(filepath.Join(bundle, firecrackerArtifactsDir), 0700); err != nil {
			t.Fatal(err)
		}
		state := firecrackerPersistedState{
			ID: fixture.id, BundlePath: bundle, Exited: true,
			APIPath:     filepath.Join(runtimeDir, firecrackerAPISocket),
			VsockPath:   filepath.Join(runtimeDir, firecrackerVsock),
			OverlayPath: filepath.Join(storageRoot, fixture.id, "overlay.ext4"),
		}
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundle, firecrackerArtifactsDir, firecrackerStateFilename), data, 0600); err != nil {
			t.Fatal(err)
		}
		if fixture.malformed {
			if err := os.WriteFile(filepath.Join(bundle, "runtime.json"), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		} else if fixture.marker != "" {
			if err := runtimecommon.WriteSandboxRuntimeMarker(bundle, fixture.marker); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, name := range []string{config.RuntimeNameFirecracker, config.RuntimeNameFirecrackerPVM} {
		t.Run(name, func(t *testing.T) {
			handler := &Handler{
				sandboxRoot: sandboxRoot, storageRoot: storageRoot, runtimeRoot: runtimeRoot,
				runtimeName: name, instances: make(map[string]*firecrackerInstance),
			}
			handler.recoverInstances(t.Context())
			for _, fixture := range fixtures {
				_, adopted := handler.instances[fixture.id]
				expected := !fixture.malformed && (fixture.marker == name || (fixture.marker == "" && name == config.RuntimeNameFirecracker))
				if adopted != expected {
					t.Errorf("recovery of %s: adopted=%v, want %v", fixture.id, adopted, expected)
				}
			}
		})
	}
}

func TestFirecrackerRecoveryRetriesBundleReadsAndChecksOwner(t *testing.T) {
	for _, fault := range []string{"runtime.json", filepath.Join(firecrackerArtifactsDir, firecrackerStateFilename)} {
		t.Run(fault, func(t *testing.T) {
			const id = "sbox-retry"
			root := t.TempDir()
			h := &Handler{
				sandboxRoot: filepath.Join(root, "containers"), storageRoot: filepath.Join(root, "storage"),
				runtimeRoot: filepath.Join(root, "runtime"), runtimeName: config.RuntimeNameFirecracker,
				instances: make(map[string]*firecrackerInstance),
			}
			bundle := filepath.Join(h.sandboxRoot, id)
			require.NoError(t, os.MkdirAll(filepath.Join(bundle, firecrackerArtifactsDir), 0700))
			state := firecrackerPersistedState{
				ID: id, BundlePath: bundle, Exited: true, ExitCode: 23, ExitSource: runtimecore.ExitFromProcess,
				APIPath:     filepath.Join(h.runtimeDirectory(id), firecrackerAPISocket),
				VsockPath:   filepath.Join(h.runtimeDirectory(id), firecrackerVsock),
				OverlayPath: filepath.Join(h.storageRoot, id, "overlay.ext4"),
			}
			data, err := json.Marshal(state)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(bundle, firecrackerArtifactsDir, firecrackerStateFilename), data, 0600))
			require.NoError(t, runtimecommon.WriteSandboxRuntimeMarker(bundle, h.runtimeName))
			path := filepath.Join(bundle, fault)
			saved, err := os.ReadFile(path)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, []byte("{"), 0600))

			foreign := &Handler{sandboxRoot: h.sandboxRoot, storageRoot: h.storageRoot, runtimeRoot: h.runtimeRoot,
				runtimeName: config.RuntimeNameFirecrackerPVM, instances: make(map[string]*firecrackerInstance)}
			_, err = foreign.Wait(t.Context(), id)
			require.Error(t, err)
			require.Empty(t, foreign.instances)
			for range 2 {
				rows, err := h.List(t.Context())
				require.NoError(t, err)
				require.Len(t, rows, 1)
				require.Equal(t, id, rows[0].ID)
				require.Equal(t, runtimecore.SandboxStatusUnknown, rows[0].Status)
				require.Error(t, rows[0].ObservationError)
			}
			require.NoError(t, os.WriteFile(path, saved, 0600))
			rows, err := h.List(t.Context())
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.Equal(t, runtimecore.SandboxStatusExited, rows[0].Status)
			exit, err := h.Wait(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, 23, exit.ExitCode)
			_, err = foreign.Wait(t.Context(), id)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.Empty(t, foreign.instances)
		})
	}
}

func TestRecoverFirecrackerExitSource(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state firecrackerPersistedState
		want  runtimecore.ExitSource
	}{
		{"lost VMM", firecrackerPersistedState{Configured: true}, runtimecore.ExitFromRuntimeStop},
		{"old terminal record", firecrackerPersistedState{Exited: true, ExitCode: 255}, runtimecore.ExitFromUnknown},
		{"guest exit 255", firecrackerPersistedState{Exited: true, ExitCode: 255, ExitSource: runtimecore.ExitFromProcess}, runtimecore.ExitFromProcess},
		{"prior VMM stop", firecrackerPersistedState{Exited: true, ExitCode: 255, ExitSource: runtimecore.ExitFromRuntimeStop}, runtimecore.ExitFromRuntimeStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{}
			instance, err := h.recoverState(tc.state)
			require.NoError(t, err)
			got := instance.result()
			if got.ExitCode != 255 || got.Source != tc.want || instance.snapshot().ExitSource != tc.want {
				t.Fatalf("recovered exit = %+v, want 255 from %q", got, tc.want)
			}
		})
	}
}
