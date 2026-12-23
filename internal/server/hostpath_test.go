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

package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func hostBind(path string, create bool) *runtime.Mount {
	return &runtime.Mount{Type: "bind", Target: "/logs", Options: []string{"ro", "rbind"},
		Source: &runtime.Mount_HostPath{HostPath: path}, CreateIfMissing: create}
}

func TestHostPathIntent(t *testing.T) {
	for _, path := range []string{"", "/", "relative", "//foo", "/foo/.", "/foo/../bar", "/foo//bar", "/foo/", "/foo\x00"} {
		require.Error(t, validateHostPathIntent(hostBind(path, true)), path)
	}
	m := hostBind("/data/leaf", true)
	require.NoError(t, validateHostPathIntent(m))
	m.Type = "tmpfs"
	require.Error(t, validateHostPathIntent(m))
	m.Type = "bind"
	m.Source = &runtime.Mount_ImageUrl{ImageUrl: "image"}
	require.Error(t, validateHostPathIntent(m))
	m.Source = &runtime.Mount_S3Config{S3Config: &runtime.S3Config{}}
	require.Error(t, validateHostPathIntent(m))
	m = hostBind("/data/leaf", false)
	m.CreateOptions = &runtime.HostPathCreateOptions{}
	require.Error(t, validateHostPathIntent(m))
	m.CreateIfMissing = true
	for _, opts := range []*runtime.HostPathCreateOptions{{Uid: ^uint32(0)}, {Gid: ^uint32(0)}, {Mode: 01000}} {
		m.CreateOptions = opts
		require.Error(t, validateHostPathIntent(m))
	}
}

func TestHostPathRootPolicy(t *testing.T) {
	r := config.HostPathRoot{Path: "/data", Source: "/dev/test", FSType: "ext4"}
	require.NoError(t, validateHostPathRoots(nil))
	require.NoError(t, validateHostPathRoots([]config.HostPathRoot{r}))
	require.True(t, underRoot("/data/a", r.Path))
	require.False(t, underRoot("/data-backup/a", r.Path))
	for _, bad := range []config.HostPathRoot{{}, {Path: "/", Source: "x", FSType: "xfs"}, {Path: "/data"}, {Path: "/data/../other", Source: "x", FSType: "xfs"}, {Path: "/other", Source: "x", FSType: "xfs", FSRoot: "relative"}, r, {Path: "/data/sub", Source: "x", FSType: "xfs"}} {
		require.Error(t, validateHostPathRoots([]config.HostPathRoot{r, bad}))
	}
}

func TestMissingHostPathMountNeverCreates(t *testing.T) {
	parent := t.TempDir()
	root := config.HostPathRoot{Path: filepath.Join(parent, "missing"), Source: "tmpfs", FSType: "tmpfs"}
	manager := newFSManager(nil)
	manager.hostPathRoots = []config.HostPathRoot{root}
	prepared := &preparedFS{manager: manager}
	for _, p := range []string{root.Path, root.Path + "/leaf", root.Path + "/../other", root.Path + "/sub/leaf"} {
		require.Error(t, prepared.prepareHostPath("runsc", hostBind(p, true)))
	}
	require.NoDirExists(t, root.Path)
	require.NoDirExists(t, filepath.Join(parent, "other"))
	require.NoError(t, os.Mkdir(root.Path, 0755))
	require.Error(t, prepared.prepareHostPath("runsc", hostBind(root.Path+"/leaf", true)))
	require.NoDirExists(t, root.Path+"/leaf")
}

func TestHostPathLeafOnly(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, "leaf")
	m := hostBind(path+"/child", true)
	_, err := openHostDirectory(m, nil)
	require.Error(t, err)
	require.NoDirExists(t, path)
	fd, err := openHostDirectory(hostBind(path, true), nil)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	require.DirExists(t, path)
	require.NoError(t, os.Symlink("leaf", parent+"/link"))
	for _, p := range []string{parent + "/link", parent + "/link/child"} {
		_, err := openHostDirectory(hostBind(p, true), nil)
		require.Error(t, err)
	}
	require.NoDirExists(t, path+"/child")
}

// /dev/shm is an existing mount on Linux, so ordinary tests exercise real mount
// identity and concurrent mkdir without requiring mount privileges.
func hostPathTestRoot(t *testing.T) (config.HostPathRoot, string) {
	t.Helper()
	mounts, err := mountinfo.GetMounts(mountinfo.SingleEntryFilter("/dev/shm"))
	require.NoError(t, err)
	if len(mounts) != 1 {
		t.Skip("requires a mounted /dev/shm")
	}
	dir, err := os.MkdirTemp("/dev/shm", "sandboxd-hostpath-test-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	mount := mounts[0]
	return config.HostPathRoot{Path: mount.Mountpoint, Source: mount.Source, FSType: mount.FSType, FSRoot: mount.Root}, dir
}

func TestHostPathChecksMountAndEveryComponent(t *testing.T) {
	root, dir := hostPathTestRoot(t)
	path := dir + "/demo/run"
	for _, field := range []string{"source", "type", "root"} {
		bad := root
		switch field {
		case "source":
			bad.Source = "wrong"
		case "type":
			bad.FSType = "wrong"
		case "root":
			bad.FSRoot = "/wrong"
		}
		_, err := openHostDirectory(hostBind(path, true), &bad)
		require.Error(t, err)
	}
	_, err := openHostDirectory(hostBind(path, false), &root)
	require.Error(t, err)
	require.NoDirExists(t, dir+"/demo")
	require.NoError(t, os.Symlink(dir, dir+"/link"))
	require.NoError(t, os.WriteFile(dir+"/file", []byte("data"), 0600))
	for _, bad := range []string{"link", "link/child", "file", "file/child"} {
		for _, create := range []bool{false, true} {
			_, err := openHostDirectory(hostBind(dir+"/"+bad, create), &root)
			require.Error(t, err, bad)
		}
	}
	require.NoDirExists(t, dir+"/child")
}

func TestHostPathConcurrentFirstUseAndRetry(t *testing.T) {
	root, dir := hostPathTestRoot(t)
	leaf := dir + "/service/job/logs"
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m := hostBind(leaf, true)
			m.CreateOptions = &runtime.HostPathCreateOptions{Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid()), Mode: 0750 + uint32(i%2)}
			<-start
			fd, err := openHostDirectory(m, &root)
			if err != nil {
				t.Error(err)
				return
			}
			defer unix.Close(fd)
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil || st.Mode&0777 < 0750 || st.Mode&0777 > 0751 {
				t.Errorf("uninitialized directory: %o, %v", st.Mode, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	info, err := os.Stat(filepath.Dir(leaf))
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm() & ^os.FileMode(0755))
	entries, err := os.ReadDir(filepath.Dir(leaf))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.NoError(t, os.WriteFile(leaf+"/data", []byte("keep"), 0600))
	var before, after unix.Stat_t
	require.NoError(t, unix.Stat(leaf, &before))
	m := hostBind(leaf, true)
	m.CreateOptions = &runtime.HostPathCreateOptions{Uid: 10001, Gid: 10002, Mode: 0700}
	fd, err := openHostDirectory(m, &root)
	require.NoError(t, err)
	require.NoError(t, unix.Fstat(fd, &after))
	require.NoError(t, unix.Close(fd))
	require.Equal(t, before.Ino, after.Ino)
	require.Equal(t, before.Mode, after.Mode)
	require.Equal(t, before.Uid, after.Uid)
	require.Equal(t, before.Gid, after.Gid)
	data, err := os.ReadFile(leaf + "/data")
	require.NoError(t, err)
	require.Equal(t, "keep", string(data))
}

func TestHostPathStaging(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_HOSTPATH_INTEGRATION") != "1" {
		t.Skip("requires CAP_SYS_ADMIN in a private mount namespace")
	}
	root, dir := hostPathTestRoot(t)
	manager := newFSManager(nil)
	manager.hostPathRoots = []config.HostPathRoot{root}
	manager.hostPathStageDir = t.TempDir() + "/stages"
	prepared := &preparedFS{manager: manager}
	defer prepared.Rollback()
	leaf := dir + "/demo/run"
	m := hostBind(leaf, true)
	m.Options = append(m.Options, "disable_file_handle_sharing", "disable_file_handle_sharing")
	require.NoError(t, prepared.prepareHostPath("runsc", m))
	stage := m.GetHostPath()
	require.NotEqual(t, leaf, stage)
	require.Equal(t, []string{"ro", "rbind", "disable_file_handle_sharing"}, m.Options)
	require.NoError(t, os.WriteFile(leaf+"/probe", []byte("ready"), 0600))
	require.NoError(t, os.Rename(leaf, leaf+"-original"))
	require.NoError(t, os.Symlink(dir, leaf))
	data, err := os.ReadFile(stage + "/probe")
	require.NoError(t, err)
	require.Equal(t, "ready", string(data))
	prepared.Rollback()
	require.NoDirExists(t, stage)
	require.FileExists(t, leaf+"-original/probe")

	other := dir + "/other"
	require.NoError(t, os.Mkdir(other, 0755))
	// Even a bind of the same device must not let the walk cross a mount.
	require.NoError(t, unix.Mount(leaf+"-original", other, "", unix.MS_BIND, ""))
	defer func() { require.NoError(t, unix.Unmount(other, unix.MNT_DETACH)) }()
	for _, create := range []bool{false, true} {
		require.ErrorIs(t, prepared.prepareHostPath("runsc", hostBind(other+"/child", create)), unix.EXDEV)
	}
	require.NoDirExists(t, leaf+"-original/child")
}

func TestHostPathLegacyLeafOptions(t *testing.T) {
	leaf := t.TempDir() + "/leaf"
	m := hostBind(leaf, true)
	m.CreateOptions = &runtime.HostPathCreateOptions{Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid()), Mode: 0750}
	for _, mode := range []uint32{0750, 0700} {
		m.CreateOptions.Mode = mode
		fd, err := openHostDirectory(m, nil)
		require.NoError(t, err)
		require.NoError(t, unix.Close(fd))
		info, err := os.Stat(leaf)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0750), info.Mode().Perm())
	}
}

func TestHostPathRejectedMountIsDefinitive(t *testing.T) {
	manager := newFSManager(newFSTestImageService())
	root := t.TempDir()
	manager.hostPathRoots = []config.HostPathRoot{{Path: root, Source: "absent", FSType: "xfs"}}
	request := fsTestStartRequest("sbox-rejected")
	request.Mounts = []*runtime.Mount{hostBind(root+"/demo/run", true)}
	_, err := manager.Prepare(t.Context(), request)
	require.Error(t, err)
	// An Unknown status causes resume to treat a conclusive local refusal
	// as an ambiguous transport result and repeatedly submit the request.
	require.Equal(t, codes.FailedPrecondition, status.Code(startFailure(t.Context(), "filesystem preparation", err)))
	require.NoDirExists(t, root+"/demo")
}

func TestHostPathSharedSource(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_HOSTPATH_INTEGRATION") != "1" {
		t.Skip("requires CAP_SYS_ADMIN in a private mount namespace")
	}
	for _, policy := range []string{"configured", "ordinary"} {
		for _, first := range []string{"creator", "consumer"} {
			for _, mode := range []string{"plain", "explicit"} {
				for _, suffix := range []string{"", "/", "//"} {
					name := fmt.Sprintf("%s/%s/%s/slashes=%d", policy, first, mode, len(suffix))
					t.Run(name, func(t *testing.T) {
						checkSharedHostPath(t, policy, first, mode, suffix)
					})
				}
			}
		}
	}
}

func checkSharedHostPath(t *testing.T, policy, first, mode, suffix string) {
	t.Helper()
	root, dir := hostPathTestRoot(t)
	manager := newFSManager(newFSTestImageService())
	manager.hostPathStageDir = t.TempDir() + "/stages"
	leaf := dir + "/leaf"
	if policy == "configured" {
		manager.hostPathRoots = []config.HostPathRoot{root}
		leaf += "/child"
	}
	const option = "disable_file_handle_sharing"
	creator := hostBind(leaf, true)
	consumer := hostBind(leaf+suffix, false)
	consumer.Target = "/other"
	consumer.Options = []string{"rw", "bind"}
	want := []string{"rw", "bind"}
	if mode == "explicit" {
		consumer.Options = append(consumer.Options, option, option)
		want = append(want, option)
	}
	req := fsTestStartRequest("sbox-shared")
	req.Runtime = "runsc"
	req.Mounts = []*runtime.Mount{creator, consumer}
	if first == "consumer" {
		req.Mounts[0], req.Mounts[1] = consumer, creator
	}
	prepared, err := manager.Prepare(t.Context(), req)
	require.NoError(t, err)
	defer prepared.Rollback()
	mounts := prepared.Mounts()
	require.Len(t, mounts, 2)
	require.Equal(t, leaf+suffix, consumer.GetHostPath())
	require.Equal(t, leaf, creator.GetHostPath())
	for i, m := range mounts {
		require.NotEqual(t, req.Mounts[i].GetHostPath(), m.GetHostPath())
		require.Equal(t, req.Mounts[i].Target, m.Target)
		require.Equal(t, req.Mounts[i].CreateIfMissing, m.CreateIfMissing)
		if m.Target == "/other" {
			require.Equal(t, want, m.Options)
		} else {
			require.Equal(t, []string{"ro", "rbind"}, m.Options)
		}
	}
	if mode == "explicit" {
		require.Equal(t, []string{"rw", "bind", option, option}, consumer.Options)
	}
	require.NoError(t, os.WriteFile(mounts[0].GetHostPath()+"/probe", []byte("ready"), 0600))
	data, err := os.ReadFile(mounts[1].GetHostPath() + "/probe")
	require.NoError(t, err)
	require.Equal(t, "ready", string(data))
	prepared.Rollback()
	for _, m := range mounts {
		require.NoDirExists(t, m.GetHostPath())
	}
}

func TestHostPathCreationOrder(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_HOSTPATH_INTEGRATION") != "1" {
		t.Skip("requires CAP_SYS_ADMIN in a private mount namespace and chown")
	}
	for _, policy := range []string{"configured", "ordinary"} {
		for _, first := range []string{"reader", "parent"} {
			t.Run(policy+"/"+first, func(t *testing.T) {
				root, dir := hostPathTestRoot(t)
				manager := newFSManager(newFSTestImageService())
				manager.hostPathStageDir = t.TempDir() + "/stages"
				if policy == "configured" {
					manager.hostPathRoots = []config.HostPathRoot{root}
				}
				parent := hostBind(dir+"/p", true)
				parent.Target = "/parent"
				parent.CreateOptions = &runtime.HostPathCreateOptions{Uid: 10001, Gid: 10002, Mode: 0700}
				child := hostBind(dir+"/p/c", true)
				child.Target = "/writer"
				reader := hostBind(dir+"/p/c", false)
				reader.Target = "/reader"
				req := fsTestStartRequest("sbox-order")
				req.Mounts = []*runtime.Mount{parent, child, reader}
				if first == "reader" {
					req.Mounts = []*runtime.Mount{reader, parent, child}
				}
				for attempt := 0; attempt < 2; attempt++ {
					prepared, err := manager.Prepare(t.Context(), req)
					require.NoError(t, err)
					prepared.Rollback()
					require.Len(t, prepared.Mounts(), 3)
					for i, m := range prepared.Mounts() {
						require.Equal(t, req.Mounts[i].Target, m.Target)
						require.Equal(t, req.Mounts[i].CreateIfMissing, m.CreateIfMissing)
					}
					var st unix.Stat_t
					require.NoError(t, unix.Stat(parent.GetHostPath(), &st))
					t.Logf("attempt %d, parent %d:%d %04o", attempt, st.Uid, st.Gid, st.Mode&0777)
					require.Equal(t, uint32(10001), st.Uid)
					require.Equal(t, uint32(10002), st.Gid)
					require.Equal(t, uint32(0700), st.Mode&0777)
					require.DirExists(t, child.GetHostPath())
					parent.CreateOptions = &runtime.HostPathCreateOptions{Uid: 10003, Gid: 10004, Mode: 0755}
				}
			})
		}
	}
}

func TestHostPathGroupsFollowFirstCreatorAndOnlyMatchDirectoryBinds(t *testing.T) {
	consumer := hostBind("/data/leaf/", false)
	creator := hostBind("/data/leaf", true)
	later := hostBind("/data/leaf", true)
	later.CreateOptions = &runtime.HostPathCreateOptions{Mode: 0750}
	other := hostBind("/data/leaf-other", true)
	nonBind := hostBind("/data/leaf", false)
	nonBind.Type = "tmpfs"
	image := &runtime.Mount{Source: &runtime.Mount_ImageUrl{ImageUrl: "/data/leaf"}}
	for _, path := range []string{"/data/leaf", "/data/leaf/", "/data/leaf//"} {
		consumer.Source = &runtime.Mount_HostPath{HostPath: path}
		groups := groupHostPaths([]*runtime.Mount{nil, consumer, image, other, nonBind, creator, later})
		require.Equal(t, [][]*runtime.Mount{{other}, {nonBind}, {creator, consumer, later}}, groups)
	}
	for _, path := range []string{"/data//leaf", "/data/./leaf", "/data/x/../leaf", "/data/leaf/child"} {
		other := hostBind(path, false)
		require.Equal(t, [][]*runtime.Mount{{other}, {creator}}, groupHostPaths([]*runtime.Mount{other, creator}))
	}
	file, directory := hostBind("/file", false), hostBind("/file/", false)
	require.Equal(t, [][]*runtime.Mount{{file}, {directory}}, groupHostPaths([]*runtime.Mount{file, directory}))
}

func TestHostPathCrashRecovery(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_HOSTPATH_INTEGRATION") != "1" {
		t.Skip("requires CAP_SYS_ADMIN in a private mount namespace")
	}
	const env = "SANDBOXD_HOSTPATH_CRASH_FIXTURE"
	if dir := os.Getenv(env); dir != "" {
		m := hostBind(dir+"/data", true)
		p := &preparedFS{manager: newFSManager(nil)}
		p.manager.hostPathStageDir = dir + "/stages"
		require.NoError(t, p.prepareHostPath("runsc", m))
		// Model a runtime that already took its own bind before the crash.
		require.NoError(t, unix.Mount(m.GetHostPath(), dir+"/runtime", "", unix.MS_BIND, ""))
		require.NoError(t, os.WriteFile(dir+"/report", []byte(m.GetHostPath()), 0600))
		require.NoError(t, unix.Kill(os.Getpid(), unix.SIGKILL))
		return
	}

	dir := t.TempDir()
	require.NoError(t, os.Mkdir(dir+"/data", 0700))
	require.NoError(t, os.WriteFile(dir+"/data/probe", []byte("keep"), 0600))
	require.NoError(t, os.Mkdir(dir+"/runtime", 0700))
	cmd := exec.Command(os.Args[0], "-test.run=^TestHostPathCrashRecovery$")
	cmd.Env = append(os.Environ(), env+"="+dir)
	output, err := cmd.CombinedOutput()
	require.Error(t, err, "%s", output)
	require.Equal(t, "signal: killed", err.Error(), "%s", output)
	defer unix.Unmount(dir+"/runtime", unix.MNT_DETACH)
	report, err := os.ReadFile(dir + "/report")
	require.NoError(t, err)
	stage := string(report)
	defer func() {
		_ = unix.Unmount(stage, unix.MNT_DETACH)
		_ = unix.Rmdir(stage)
	}()
	require.FileExists(t, stage+"/probe")
	manager := newFSManager(nil)
	manager.hostPathStageDir = dir + "/stages"

	// A live reference or a replacement bind must keep the stage intact.
	busy, err := os.Open(stage)
	require.NoError(t, err)
	require.NoError(t, manager.Restore(nil))
	require.FileExists(t, stage+"/probe")
	require.NoError(t, busy.Close())
	require.NoError(t, os.Mkdir(dir+"/other", 0700))
	require.NoError(t, unix.Mount(dir+"/other", stage, "", unix.MS_BIND, ""))
	require.NoError(t, manager.Restore(nil))
	require.NoFileExists(t, stage+"/probe")
	require.NoError(t, unix.Unmount(stage, 0))
	require.FileExists(t, stage+"/probe")

	empty := manager.hostPathStageDir + "/bind-123-456"
	require.NoError(t, os.Mkdir(empty, 0700))
	unrelated := manager.hostPathStageDir + "/bind-123-backup"
	require.NoError(t, os.Mkdir(unrelated, 0700))
	require.NoError(t, manager.Restore(nil))
	require.DirExists(t, unrelated)
	_, err = hostPathMountID(unix.AT_FDCWD, dir, unix.STATX_MNT_ID_UNIQUE)
	unique := err == nil
	if unique {
		require.NoDirExists(t, stage)
	} else {
		require.ErrorIs(t, err, unix.EOPNOTSUPP)
		require.FileExists(t, stage+"/probe")
	}
	require.NoDirExists(t, empty)
	for _, source := range []string{"/runtime", "/data"} {
		data, err := os.ReadFile(dir + source + "/probe")
		require.NoError(t, err)
		require.Equal(t, "keep", string(data))
	}

	// Put an idle replacement at a path whose recorded ID matches it. This
	// models both ordinary ID reuse and a unique ID from another boot.
	for _, tc := range []struct {
		name   string
		mask   int
		suffix string
	}{
		{"recycled-id", unix.STATX_MNT_ID, ""},
		{"different-boot", unix.STATX_MNT_ID_UNIQUE, ".00000000-0000-0000-0000-000000000000"},
	} {
		if tc.mask == unix.STATX_MNT_ID_UNIQUE && !unique {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			other := dir + "/other"
			require.NoError(t, unix.Mount(dir+"/data", other, "", unix.MS_BIND, ""))
			defer unix.Unmount(other, unix.MNT_DETACH)
			id, err := hostPathMountID(unix.AT_FDCWD, other, tc.mask)
			require.NoError(t, err)
			replacement := filepath.Join(manager.hostPathStageDir, fmt.Sprintf("bind-%d%s-123", id, tc.suffix))
			require.NoError(t, os.Mkdir(replacement, 0700))
			require.NoError(t, unix.Mount(other, replacement, "", unix.MS_MOVE, ""))
			defer unix.Unmount(replacement, unix.MNT_DETACH)
			require.NoError(t, manager.Restore(nil))
			require.FileExists(t, replacement+"/probe", "a mount ID alone is not proof of ownership")
		})
	}
}

func TestHostPathStageDirectoryRejectsUntrustedPaths(t *testing.T) {
	dir := t.TempDir()
	manager := newFSManager(nil)
	manager.hostPathStageDir = dir + "/stages"
	require.NoError(t, os.Mkdir(dir+"/other", 0700))
	require.NoError(t, os.Mkdir(dir+"/other/bind-123-456", 0700))
	require.NoError(t, os.Symlink(dir+"/other", manager.hostPathStageDir))
	require.Error(t, checkHostPathStageDir(manager.hostPathStageDir))
	manager.recoverHostPathStages()
	require.DirExists(t, dir+"/other/bind-123-456")
	require.NoError(t, os.Chmod(dir+"/other", 0777))
	require.Error(t, checkHostPathStageDir(dir+"/other"))
}

func TestHostPathSharedWithoutCreator(t *testing.T) {
	root, dir := hostPathTestRoot(t)
	manager := newFSManager(newFSTestImageService())
	manager.hostPathRoots = []config.HostPathRoot{root}
	req := fsTestStartRequest("sbox-consumers")
	req.Runtime = "runsc"
	leaf := dir + "/missing/leaf"
	req.Mounts = []*runtime.Mount{hostBind(leaf, false), hostBind(leaf, false)}
	req.Mounts[0].Target = "/workspace"
	_, err := manager.Prepare(t.Context(), req)
	require.ErrorIs(t, err, unix.ENOENT)
	require.NoDirExists(t, dir+"/missing")
}
