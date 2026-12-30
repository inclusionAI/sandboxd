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

package runtime

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
)

func Test_combineEnvs(t *testing.T) {
	type args struct {
		envs      []string
		overrides []*runtime.KeyValue
	}
	tests := []struct {
		name string
		args args
		want []string
	}{
		{
			name: "combineEnvs",
			args: args{
				envs: []string{"a=1", "b=2"},
				overrides: []*runtime.KeyValue{
					{
						Key:   "c",
						Value: "3",
					},
				},
			},
			want: []string{"a=1", "b=2", "c=3"},
		},
		{
			name: "combineEnvs-0",
			args: args{
				envs: []string{"a=1", "b=2"},
				overrides: []*runtime.KeyValue{
					{
						Key:   "a",
						Value: "3",
					},
				},
			},
			want: []string{"b=2", "a=3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := combineEnvs(tt.args.envs, tt.args.overrides)
			sort.Strings(got)
			sort.Strings(tt.want)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("combineEnvs() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGenerateOciAddsMissingBindOption(t *testing.T) {
	loader, err := NewBundleLoader("", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	legacyOptions := []string{"ro", "nosuid"}
	bundle, _, err := loader.GenerateOci(OciLoadOptions{
		SandboxID:  "sandbox-id",
		CgroupPath: "/sandbox/test",
		Config: StartConfig{
			Rootfs:    t.TempDir(),
			Resources: &runtime.LinuxSandboxResources{},
			Mounts: []*runtime.Mount{
				{Target: "/legacy", Type: "bind", Options: legacyOptions},
				{Target: "/explicit", Type: "bind", Options: []string{"bind", "ro"}},
				{Target: "/recursive", Type: "bind", Options: []string{"rbind", "ro"}},
				{Target: "/erofs", Type: "erofs", Options: []string{"ro"}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := LoadSpec(filepath.Join(bundle, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"/legacy":    {"bind", "ro", "nosuid"},
		"/explicit":  {"bind", "ro"},
		"/recursive": {"rbind", "ro"},
		"/erofs":     {"ro"},
	}
	for _, mount := range spec.Mounts {
		if expected, ok := want[mount.Destination]; ok {
			if !reflect.DeepEqual(mount.Options, expected) {
				t.Errorf("%s options = %v, want %v", mount.Destination, mount.Options, expected)
			}
			delete(want, mount.Destination)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing mounts: %v", want)
	}
	if !reflect.DeepEqual(legacyOptions, []string{"ro", "nosuid"}) {
		t.Errorf("request options changed: %v", legacyOptions)
	}
}

func TestGenerateOciPreservesEntrypoint(t *testing.T) {
	loader, err := NewBundleLoader("", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	command := []string{
		"/opt/runtime/bin/bootstrap",
		"--config",
		"/etc/sandbox/runtime.yaml",
	}
	_, spec, err := loader.GenerateOci(OciLoadOptions{
		SandboxID:  "sandbox-id",
		CgroupPath: "/sandbox/test",
		Config: StartConfig{
			Rootfs:    t.TempDir(),
			Command:   command,
			Resources: &runtime.LinuxSandboxResources{},
			Mounts: []*runtime.Mount{{
				Target: "/opt/runtime",
				Type:   "erofs",
				Source: &runtime.Mount_HostPath{HostPath: "/runtime.img"},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(spec.Process.Args, command) {
		t.Fatalf("args = %v, want %v", spec.Process.Args, command)
	}
}

func TestGenerateOciOverridesMountDestinations(t *testing.T) {
	for _, mode := range []string{"ro", "rw"} {
		t.Run(mode, func(t *testing.T) {
			loader, err := NewBundleLoader("", t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			loader.baseSpec.Mounts = []Mount{
				{Destination: "/app/logs", Source: "/default-logs", Type: "bind", Options: []string{"rw", "rbind", "rprivate"}},
				{Destination: "/app/logs/nested", Source: "/nested", Type: "bind", Options: []string{"ro"}},
			}
			baseline := loader.baseSpec.DeepCopy()
			_, spec, err := loader.GenerateOci(OciLoadOptions{
				SandboxID:  "sandbox-mount-override",
				CgroupPath: "/sandbox/mount-override",
				Config: StartConfig{
					Rootfs: t.TempDir(), Resources: &runtime.LinuxSandboxResources{},
					Mounts: []*runtime.Mount{
						{Target: "/app/logs", Type: "bind", Source: &runtime.Mount_HostPath{HostPath: "/explicit-logs"}, Options: []string{mode, "rbind"}},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			want := []Mount{
				{Destination: "/app/logs", Source: "/explicit-logs", Type: "bind", Options: []string{mode, "rbind"}},
				baseline.Mounts[1],
			}
			if !reflect.DeepEqual(spec.Mounts, want) {
				t.Fatalf("mounts = %#v, want %#v", spec.Mounts, want)
			}
			if !reflect.DeepEqual(loader.baseSpec.Mounts, baseline.Mounts) {
				t.Fatal("per-sandbox override changed the shared baseline")
			}
		})
	}
}

func TestGenerateOciAppliesRequestedRootfsMode(t *testing.T) {
	tests := []struct {
		name               string
		baseReadonly       bool
		requestReadonly    bool
		writableLayerBytes uint64
		wantReadonly       bool
	}{
		{
			name:            "readonly request overrides writable base",
			requestReadonly: true,
			wantReadonly:    true,
		},
		{
			name:         "writable request overrides readonly base",
			baseReadonly: true,
		},
		{
			name:               "writable layer overrides readonly request",
			requestReadonly:    true,
			writableLayerBytes: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loader, err := NewBundleLoader("", t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			loader.baseSpec.Root.Readonly = tt.baseReadonly
			_, spec, err := loader.GenerateOci(OciLoadOptions{
				SandboxID:  "sandbox-rootfs-mode",
				CgroupPath: "/sandbox/rootfs-mode",
				Config: StartConfig{
					Rootfs:                  t.TempDir(),
					RootfsReadonly:          tt.requestReadonly,
					Resources:               &runtime.LinuxSandboxResources{},
					WritableLayerLimitBytes: tt.writableLayerBytes,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if spec.Root.Readonly != tt.wantReadonly {
				t.Fatalf("root readonly = %v, want %v", spec.Root.Readonly, tt.wantReadonly)
			}
		})
	}
}

func TestGenerateOciAppliesProviderUpdatesLast(t *testing.T) {
	loader, err := NewBundleLoader("", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, spec, err := loader.GenerateOci(OciLoadOptions{
		SandboxID:  "sandbox-gpu",
		CgroupPath: "/sandbox/gpu",
		Config: StartConfig{
			Rootfs:    t.TempDir(),
			Resources: &runtime.LinuxSandboxResources{},
			Envs: []*runtime.KeyValue{{
				Key:   "NVIDIA_VISIBLE_DEVICES",
				Value: "caller-value",
			}},
			Annotations: map[string]string{
				"sandbox.akernel.dev/xpu-allocation": "caller-value",
			},
			SpecUpdates: &SpecUpdates{
				Envs: []*runtime.KeyValue{{
					Key:   "NVIDIA_VISIBLE_DEVICES",
					Value: "GPU-uuid-0,GPU-uuid-2",
				}},
				Prestart: []Hook{{
					Path: "/usr/bin/nvidia-container-runtime-hook",
					Args: []string{"nvidia-container-runtime-hook", "prestart"},
				}},
				Annotations: map[string]string{
					"sandbox.akernel.dev/xpu-allocation": "sandboxd-value",
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !containsString(spec.Process.Env, "NVIDIA_VISIBLE_DEVICES=GPU-uuid-0,GPU-uuid-2") {
		t.Fatalf("provider environment missing from %v", spec.Process.Env)
	}
	if len(spec.Hooks.Prestart) != 1 ||
		spec.Hooks.Prestart[0].Path != "/usr/bin/nvidia-container-runtime-hook" {
		t.Fatalf("provider hook missing from %+v", spec.Hooks)
	}
	if got := spec.Annotations["sandbox.akernel.dev/xpu-allocation"]; got != "sandboxd-value" {
		t.Fatalf("provider annotation = %q, want sandboxd-value", got)
	}
}

func TestGenerateOciAppliesAscendDevicesCgroupAndMounts(t *testing.T) {
	loader, err := NewBundleLoader("", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	major, minor := int64(240), int64(3)
	_, spec, err := loader.GenerateOci(OciLoadOptions{
		SandboxID: "sandbox-npu", CgroupPath: "/sandbox/npu",
		Config: StartConfig{
			Rootfs: t.TempDir(), Resources: &runtime.LinuxSandboxResources{},
			SpecUpdates: &SpecUpdates{
				LinuxDevices: []LinuxDevice{{Path: "/dev/davinci3", Type: "c", Major: major, Minor: minor}},
				DeviceCgroupRules: []LinuxDeviceCgroup{{
					Allow: true, Type: "c", Major: &major, Minor: &minor, Access: "rwm",
				}},
				Mounts: []Mount{{
					Destination: "/usr/local/Ascend/driver/lib64/driver", Type: "bind",
					Source: "/usr/local/Ascend/driver/lib64/driver", Options: []string{"ro", "rbind"},
				}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Linux.Devices) != 1 || spec.Linux.Devices[0].Path != "/dev/davinci3" {
		t.Fatalf("provider devices missing from %+v", spec.Linux.Devices)
	}
	for name, set := range map[string][]string{
		"bounding":    spec.Process.Capabilities.Bounding,
		"effective":   spec.Process.Capabilities.Effective,
		"inheritable": spec.Process.Capabilities.Inheritable,
		"permitted":   spec.Process.Capabilities.Permitted,
	} {
		if containsString(set, "CAP_DAC_OVERRIDE") {
			t.Fatalf("provider unexpectedly added CAP_DAC_OVERRIDE to %s set: %v", name, set)
		}
	}
	if len(spec.Linux.Resources.Devices) != 1 || spec.Linux.Resources.Devices[0].Access != "rwm" {
		t.Fatalf("provider cgroup rule missing from %+v", spec.Linux.Resources.Devices)
	}
	if len(spec.Mounts) == 0 || spec.Mounts[len(spec.Mounts)-1].Destination !=
		"/usr/local/Ascend/driver/lib64/driver" {
		t.Fatalf("provider mount missing from %+v", spec.Mounts)
	}
}

func TestGenerateOciWithoutCgroup(t *testing.T) {
	loader, err := NewBundleLoader("", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	shares := uint64(1024)
	memory := int64(512 << 20)
	_, spec, err := loader.GenerateOci(OciLoadOptions{
		SandboxID: "sandbox-no-cgroup",
		Config: StartConfig{
			Rootfs:        t.TempDir(),
			DisableCgroup: true,
			Resources: &runtime.LinuxSandboxResources{
				CpuShares:          shares,
				MemoryLimitInBytes: memory,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Linux.CgroupsPath != "" {
		t.Fatalf("cgroupsPath = %q, want empty", spec.Linux.CgroupsPath)
	}
	if spec.Linux.Resources != nil {
		t.Fatalf("Linux resources = %+v, want nil", spec.Linux.Resources)
	}
}

func TestGenerateOciRejectsEscapingSandboxID(t *testing.T) {
	loader, err := NewBundleLoader("", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = loader.GenerateOci(OciLoadOptions{
		SandboxID:  "../outside",
		CgroupPath: "/sandbox/test",
		Config: StartConfig{
			Rootfs:  t.TempDir(),
			Command: []string{"/bin/true"},
		},
	})
	if err == nil {
		t.Fatal("GenerateOci accepted a sandbox ID that escapes the bundle root")
	}
}

func TestGenerateOciUsesDiskBackedRootfsImageOverlay(t *testing.T) {
	bundleRoot := t.TempDir()
	rootfsImage := filepath.Join(t.TempDir(), "rootfs.img")
	if err := os.WriteFile(rootfsImage, []byte("erofs-placeholder"), 0644); err != nil {
		t.Fatal(err)
	}
	loader, err := NewBundleLoader("", bundleRoot)
	if err != nil {
		t.Fatal(err)
	}
	filestoreDir := filepath.Join(t.TempDir(), "filestore")
	_, spec, err := loader.GenerateOci(OciLoadOptions{
		SandboxID:  "sandbox-storage",
		CgroupPath: "/sandbox/storage",
		Config: StartConfig{
			Rootfs:                  rootfsImage,
			Resources:               &runtime.LinuxSandboxResources{},
			WritableLayerLimitBytes: 1 << 30,
		},
		UseGVisorRootfsImageAnnotations: true,
		RootfsOverlayDir:                filestoreDir,
		RootfsOverlaySize:               "1073741824",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Annotations[GVisorRootfsAnnotationPrefix+"overlay"]; got != "dir="+filestoreDir {
		t.Fatalf("rootfs overlay annotation = %q", got)
	}
	if got := spec.Annotations[GVisorRootfsAnnotationPrefix+"options"]; got != "size=1073741824" {
		t.Fatalf("rootfs options annotation = %q", got)
	}
	if spec.Root.Path != "rootfs" {
		t.Fatalf("root path = %q, want placeholder rootfs", spec.Root.Path)
	}
}

func TestGenerateOciRejectsMemoryBackedRootfsImageOverlay(t *testing.T) {
	rootfsImage := filepath.Join(t.TempDir(), "rootfs.img")
	if err := os.WriteFile(rootfsImage, []byte("erofs-placeholder"), 0644); err != nil {
		t.Fatal(err)
	}
	loader, err := NewBundleLoader("", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	loader.baseSpec.Root.Readonly = false
	_, _, err = loader.GenerateOci(OciLoadOptions{
		SandboxID:  "sandbox-storage",
		CgroupPath: "/sandbox/storage",
		Config: StartConfig{
			Rootfs:    rootfsImage,
			Resources: &runtime.LinuxSandboxResources{},
		},
		UseGVisorRootfsImageAnnotations: true,
	})
	if err == nil || !strings.Contains(err.Error(), "requires a filestore directory") {
		t.Fatalf("GenerateOci() error = %v, want missing filestore error", err)
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestGenerateOciProcessUser(t *testing.T) {
	umask := uint32(0027)
	for _, tc := range []struct {
		name       string
		user       *User
		checkpoint string
		want       User
	}{
		{"omitted preserves base", nil, "", User{UID: 2000, GID: 2001, AdditionalGids: []uint32{2002}, Umask: &umask}},
		{"numeric user clears old groups", &User{UID: 1000, GID: 1001}, "", User{UID: 1000, GID: 1001, Umask: &umask}},
		{"explicit root overrides base", &User{}, "", User{Umask: &umask}},
		{"restore bundle retains configured base", nil, "/checkpoint", User{UID: 2000, GID: 2001, AdditionalGids: []uint32{2002}, Umask: &umask}},
		{"restore bundle accepts caller user", &User{UID: 1000, GID: 1001}, "/checkpoint", User{UID: 1000, GID: 1001, Umask: &umask}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loader, err := NewBundleLoader("", t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			base := User{UID: 2000, GID: 2001, AdditionalGids: []uint32{2002}, Umask: &umask}
			loader.baseSpec.Process.User = base
			_, spec, err := loader.GenerateOci(OciLoadOptions{SandboxID: "sbox-user", CgroupPath: "/sandbox/test", Config: StartConfig{Rootfs: t.TempDir(), Resources: &runtime.LinuxSandboxResources{}, ProcessUser: tc.user, CheckpointDir: tc.checkpoint}})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(spec.Process.User, tc.want) {
				t.Fatalf("user = %#v, want %#v", spec.Process.User, tc.want)
			}
			if !reflect.DeepEqual(loader.baseSpec.Process.User, base) {
				t.Fatal("base spec mutated")
			}
		})
	}
}

func TestProviderMountKeepsLayeredParentOrder(t *testing.T) {
	spec := &Spec{Mounts: []Mount{{Destination: "/driver/lib", Source: "/app/lib", Type: "bind"}}}
	updates := &SpecUpdates{Mounts: []Mount{
		{Destination: "/driver", Source: "/host/driver", Type: "bind", Options: []string{"ro"}},
	}}
	if err := applyProviderDevicesAndMounts(spec, updates); err != nil {
		t.Fatal(err)
	}
	if spec.Mounts[0].Destination != "/driver" || spec.Mounts[1].Destination != "/driver/lib" {
		t.Fatalf("parent must mount before the explicit child: %+v", spec.Mounts)
	}
}
