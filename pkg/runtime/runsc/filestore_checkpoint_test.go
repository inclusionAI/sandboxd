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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
)

func writeFilestoreFixture(t *testing.T, checkpointDir, manifest string) string {
	t.Helper()
	dir := filepath.Join(checkpointDir, filestoreDirectoryName)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filestoreManifestName), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFilestoreRestoreDirectory(t *testing.T) {
	for _, tc := range []struct {
		name, manifest, file string
		wantErr              bool
	}{
		{name: "empty-set", manifest: `{"filestores":[]}`},
		{name: "null-set", manifest: `{"filestores":null}`},
		{name: "unused-filestore", manifest: `{"filestores":[{"file":"filestore-0","size_bytes":0}]}`, file: "filestore-0"},
		{name: "missing-field", manifest: `{}`, wantErr: true},
		{name: "bad-json", manifest: `{`, wantErr: true},
		{name: "missing-file", manifest: `{"filestores":[{"file":"filestore-0"}]}`, wantErr: true},
		{name: "size-mismatch", manifest: `{"filestores":[{"file":"filestore-0","size_bytes":4}]}`, file: "filestore-0", wantErr: true},
		{name: "escape", manifest: `{"filestores":[{"file":"../outside"}]}`, wantErr: true},
		{name: "absolute", manifest: `{"filestores":[{"file":"/outside"}]}`, wantErr: true},
		{name: "duplicate", manifest: `{"filestores":[{"file":"filestore-0"},{"file":"filestore-0"}]}`, file: "filestore-0", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := writeFilestoreFixture(t, root, tc.manifest)
			if tc.file != "" {
				if err := os.WriteFile(filepath.Join(dir, tc.file), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := filestoreRestoreDirectory(root)
			if (err != nil) != tc.wantErr {
				t.Fatalf("directory=%q, error=%v, want error=%v", got, err, tc.wantErr)
			}
			if err == nil && got != dir {
				t.Fatalf("got %q, want %q", got, dir)
			}
		})
	}
}

func TestFilestoreRestoreRejectsPartialAndSymlinkedArtifacts(t *testing.T) {
	for _, target := range []string{"directory", "manifest", "filestore", "partial"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			dir := writeFilestoreFixture(t, root, `{"filestores":[{"file":"filestore-0","size_bytes":0}]}`)
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, nil, 0600); err != nil {
				t.Fatal(err)
			}
			var link string
			switch target {
			case "directory":
				if err := os.RemoveAll(dir); err != nil {
					t.Fatal(err)
				}
				link = dir
			case "manifest", "partial":
				link = filepath.Join(dir, filestoreManifestName)
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
			case "filestore":
				link = filepath.Join(dir, "filestore-0")
			}
			if target != "partial" {
				if err := os.Symlink(outside, link); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := filestoreRestoreDirectory(root); err == nil {
				t.Fatal("accepted incomplete or symlinked artifact")
			}
		})
	}
	if dir, err := filestoreRestoreDirectory(t.TempDir()); err != nil || dir != "" {
		t.Fatalf("legacy checkpoint: %q, %v", dir, err)
	}
}

func TestReflinkCheckpointRequiresManifest(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "runsc")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	c := NewClientWithOptions(binary, dir, Options{ReflinkFilestores: true})
	if err := c.Checkpoint(context.Background(), "source", dir, false, true); err == nil || !strings.Contains(err.Error(), "manifest") {
		t.Fatalf("checkpoint error = %v", err)
	}
}

func TestReflinkCheckpointArguments(t *testing.T) {
	root := t.TempDir()
	binary, argsPath := filepath.Join(root, "runsc"), filepath.Join(root, "args")
	t.Setenv("RUNSC_TEST_ARGS", argsPath)
	script := `#!/bin/sh
printf '%s\n' "$@" > "$RUNSC_TEST_ARGS"
for arg do
  case "$arg" in
    --filestore-snapshot-dir=*)
      dir="${arg#*=}"
      mkdir -p "$dir"
      printf '{"filestores":[]}\n' > "$dir/filestores.json"
      ;;
  esac
done
`
	if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	checkpoint := filepath.Join(root, "checkpoint")
	c := NewClientWithOptions(binary, root, Options{ReflinkFilestores: true})
	if err := c.Checkpoint(context.Background(), "source", checkpoint, false, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(data)), "\n")
	for _, want := range []string{"--skip-filestore-pages", "--filestore-snapshot-dir=" + filepath.Join(checkpoint, "filestores"), "--leave-running"} {
		if !slices.Contains(args, want) {
			t.Fatalf("missing %q in %q", want, args)
		}
	}
}

func TestCreateAdoptsOnlyForRestore(t *testing.T) {
	root := t.TempDir()
	binary, argsPath := filepath.Join(root, "runsc"), filepath.Join(root, "args")
	t.Setenv("RUNSC_TEST_ARGS", argsPath)
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RUNSC_TEST_ARGS\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	c := NewClientWithOptions(binary, root, Options{FilestoreDir: root, ReflinkFilestores: true})
	for _, adopt := range []string{filepath.Join(root, "saved", "filestores"), ""} {
		if err := c.Create(context.Background(), StartArgs{ID: "target", BundleDir: root, FilestoreAdoptDir: adopt}); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(argsPath)
		if err != nil {
			t.Fatal(err)
		}
		args := strings.Split(strings.TrimSpace(string(data)), "\n")
		parent := slices.Index(args, "--filestore-parent-mountns=true")
		if parent < 0 || parent >= slices.Index(args, "create") {
			t.Fatalf("source and checkpoint must use the launcher mount: %q", args)
		}
		clone := slices.Index(args, "--filestore-clone-on-adopt=true")
		if adopt == "" {
			if clone >= 0 {
				t.Fatal("adoption leaked into a fresh sandbox")
			}
		} else if clone < 0 || clone >= slices.Index(args, "create") || !slices.Contains(args, "--filestore-adopt-dir="+adopt) {
			t.Fatalf("adoption must precede create: %q", args)
		}
	}
	for _, arg := range []string{"--filestore-adopt-dir=/outside", "--filestore-clone-on-adopt=false", "--filestore-parent-mountns=false"} {
		if err := validateExtraArgs([]string{arg}); err == nil {
			t.Fatalf("operator flag overrode artifact ownership: %q", arg)
		}
	}
}

type filestoreRestoreClient struct {
	successfulRunscClient
	created  StartArgs
	restored bool
}

func (c *filestoreRestoreClient) Create(_ context.Context, args StartArgs) error {
	c.created = args
	return nil
}
func (c *filestoreRestoreClient) Restore(context.Context, StartArgs, string) error {
	c.restored = true
	return nil
}

func TestHandlerRestoresFilestoresInFullMode(t *testing.T) {
	root, checkpoint := t.TempDir(), t.TempDir()
	dir := writeFilestoreFixture(t, checkpoint, `{"filestores":[]}`)
	c := &filestoreRestoreClient{}
	h := &Handler{runsc: c, filestoreDir: root, ociLoader: staticOciLoader{bundlePath: root, spec: &runtimecore.Spec{Root: &runtimecore.Root{Path: root}}}}
	if err := h.Restore(context.Background(), runtimecore.StartConfig{ID: "target", CheckpointDir: checkpoint, Network: &networkmanager.NetResource{}}); err != nil {
		t.Fatal(err)
	}
	if c.created.FilestoreAdoptDir != dir || !c.restored {
		t.Fatalf("restore did not adopt artifact before loading state: %+v", c)
	}
}

func TestHandlerValidatesReflinkMode(t *testing.T) {
	cfg := config.Config{RootDir: filepath.Join(t.TempDir(), "root")}
	cfg.RuntimeConfig.FilestoreDir = t.TempDir()
	cfg.RuntimeConfig.Runsc.CheckpointMode = "reflink"
	h, err := NewHandler(cfg, "runsc", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !h.runsc.(*Client).Options.ReflinkFilestores {
		t.Fatal("reflink mode was not propagated")
	}
	cfg.RuntimeConfig.Runsc.CheckpointMode = "incremental"
	if h, err := NewHandler(cfg, "runsc", nil); err != nil || !h.runsc.(*Client).Options.IncrementalFilestores {
		t.Fatalf("incremental mode was not propagated: %v", err)
	}
}

func TestIncrementalGenerationState(t *testing.T) {
	root := t.TempDir()
	c := NewClientWithOptions("runsc", root, Options{FilestoreDir: root, IncrementalFilestores: true})
	origin := t.TempDir()
	manifest := filepath.Join(origin, filestoreManifestName)
	if err := os.WriteFile(manifest, []byte(`{"filestores":[{"file":"filestore-0"},{"file":"filestore-1"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.createGenerationState("worker", origin); err == nil {
		t.Fatal("accepted multiple filestores")
	}
	if err := os.WriteFile(manifest, []byte(`{"filestores":[{"file":"filestore-0"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.createGenerationState("worker", origin); err != nil {
		t.Fatal(err)
	}
	// A running sandbox keeps its capture lineage across a daemon restart.
	restarted := NewClientWithOptions("runsc", root, Options{FilestoreDir: root})
	if exists, err := restarted.hasGenerationState("worker"); err != nil || !exists {
		t.Fatalf("lost capture state: %v", err)
	}
	if err := restarted.removeGenerationState("worker"); err != nil {
		t.Fatal(err)
	}
	if exists, err := restarted.hasGenerationState("worker"); err != nil || exists {
		t.Fatalf("retained deleted generation state: %v", err)
	}
}

func TestGenerationCrashRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, head string
		want       []string
	}{
		{"first capture", "", nil},
		{"before rename", `{"generation":"g1","remote":"/out/g1","frozen":"frozen-1"}`, []string{"frozen-1"}},
		{"after rename", `{"generation":"g2","remote":"/out/g2","frozen":"frozen-2"}`, []string{"frozen-2"}},
		{"torn head", "{", []string{"frozen-1", "frozen-2", "images-2", "latest.tmp"}},
		{"invalid head", `{"frozen":"../other"}`, []string{"frozen-1", "frozen-2", "images-2", "latest.tmp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			c := NewClientWithOptions("runsc", root, Options{FilestoreDir: root})
			require.NoError(t, c.createGenerationState("worker", ""))
			dir := c.generationState("worker")
			for _, name := range []string{"frozen-1", "frozen-2", "images-2", "unrelated"} {
				require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0700))
			}
			for _, name := range []string{"origin", "latest.tmp"} {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("untouched"), 0600))
			}
			if tc.head != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "latest.json"), []byte(tc.head), 0600))
			}
			for i := 0; i < 2; i++ {
				require.NoError(t, recoverGenerationCaches(root))
			}
			for _, name := range []string{"frozen-1", "frozen-2", "images-2", "latest.tmp"} {
				_, err := os.Stat(filepath.Join(dir, name))
				if slices.Contains(tc.want, name) {
					require.NoError(t, err, name)
				} else {
					require.ErrorIs(t, err, os.ErrNotExist, name)
				}
			}
			require.DirExists(t, filepath.Join(dir, "unrelated"))
			require.FileExists(t, filepath.Join(dir, "origin"))
			if tc.head != "" {
				data, err := os.ReadFile(filepath.Join(dir, "latest.json"))
				require.NoError(t, err)
				require.Equal(t, tc.head, string(data))
			}
		})
	}
}

func TestGenerationRecoveryHonorsInheritedPublisherLock(t *testing.T) {
	root := t.TempDir()
	c := NewClientWithOptions("runsc", root, Options{FilestoreDir: root})
	require.NoError(t, c.createGenerationState("worker", ""))
	dir := c.generationState("worker")
	stage := filepath.Join(dir, "images-1")
	require.NoError(t, os.Mkdir(stage, 0700))
	lock, err := lockGeneration(dir)
	require.NoError(t, err)
	defer lock.Close()
	// A child holding the inherited directory FD outlives the parent's FD.
	cmd := exec.Command("cat")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	defer stdin.Close()
	cmd.ExtraFiles = []*os.File{lock}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	require.NoError(t, lock.Close())
	require.NoError(t, recoverGenerationCaches(root))
	require.ErrorIs(t, c.removeGenerationState("worker"), unix.EWOULDBLOCK)
	require.DirExists(t, stage)
	require.NoError(t, stdin.Close())
	require.NoError(t, cmd.Wait())
	require.NoError(t, recoverGenerationCaches(root))
	require.NoDirExists(t, stage)
}

func TestCaptureKeepsParentOnPartialCASPublication(t *testing.T) {
	for _, failure := range []string{"memory", "rwfs"} {
		t.Run(failure, func(t *testing.T) {
			root := t.TempDir()
			binary := filepath.Join(root, "fake-runsc")
			script := `#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
 case "$1" in --filestore-snapshot-dir=*) frozen=${1#*=} ;; --image-path) shift; image=$1 ;; esac
 shift
done
echo core > "$image/checkpoint.img"
echo meta > "$image/pages_meta.img"
dd if=/dev/zero bs=4096 count=1 of="$image/pages.img" 2>/dev/null
truncate -s 4096 "$frozen/filestore-0"
echo '{"filestores":[{"file":"filestore-0","size_bytes":4096}]}' > "$frozen/filestores.json"
`
			if failure == "memory" {
				script += `echo bad >> "$image/pages.img"`
			} else {
				script += `rm "$frozen/filestores.json"`
			}
			require.NoError(t, os.WriteFile(binary, []byte(script), 0700))
			c := NewClientWithOptions(binary, root, Options{FilestoreDir: root, CASPoolDir: filepath.Join(root, "pool"), FilestoreFormat: "cas-indexed", MemoryCASMode: "tenant_cas", MaxPacksPerSnapshot: 4})
			require.NoError(t, c.createGenerationState("b", ""))
			state := c.generationState("b")
			parent := filepath.Join(state, "frozen-1")
			require.NoError(t, os.Mkdir(parent, 0700))
			require.NoError(t, commitCASGeneration(state, parent, t.TempDir()))
			head := filepath.Join(state, "latest.json")
			before, err := os.ReadFile(head)
			require.NoError(t, err)
			out := t.TempDir()
			err = c.captureGeneration(withCheckpointTenant(context.Background(), "test"), "b", out, nil)
			require.Error(t, err)
			after, err := os.ReadFile(head)
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.DirExists(t, parent)
			if failure == "rwfs" {
				require.FileExists(t, filepath.Join(out, pagesIndexFileName))
			}
		})
	}
}
