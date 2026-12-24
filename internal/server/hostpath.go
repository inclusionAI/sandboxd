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
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/moby/sys/mountinfo"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

func cleanAbsolute(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && strings.IndexFunc(path, unicode.IsControl) < 0
}

func underRoot(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

func validateHostPathRoots(roots []config.HostPathRoot) error {
	for i, root := range roots {
		if !cleanAbsolute(root.Path) || root.Path == "/" || root.Source == "" || root.FSType == "" ||
			(root.FSRoot != "" && !cleanAbsolute(root.FSRoot)) {
			return fmt.Errorf("invalid host_path_roots[%d]: require normalized path, mount source and fs_type", i)
		}
		for _, other := range roots[:i] {
			if underRoot(root.Path, other.Path) || underRoot(other.Path, root.Path) {
				return fmt.Errorf("overlapping HostPath roots %q and %q", root.Path, other.Path)
			}
		}
	}
	return nil
}

func validateHostPathIntent(m *runtime.Mount) error {
	if m.CreateOptions != nil && (!m.CreateIfMissing || m.CreateOptions.Uid == math.MaxUint32 ||
		m.CreateOptions.Gid == math.MaxUint32 || m.CreateOptions.Mode > 0777) {
		return fmt.Errorf("invalid HostPath create_options: %w", errord.ErrInvalidArgument)
	}
	if m.CreateIfMissing && (m.Type != "bind" || !cleanAbsolute(m.GetHostPath()) || m.GetHostPath() == "/") {
		return fmt.Errorf("create_if_missing requires an absolute HostPath bind directory: %w", errord.ErrInvalidArgument)
	}
	return nil
}

// Match the opened directory, not just a path prefix or the device of an
// ancestor. A different bind of the same filesystem can expose unrelated data.
func verifyHostPathRoot(fd int, root config.HostPathRoot) error {
	id, err := hostPathMountID(fd, "", unix.STATX_MNT_ID)
	if err != nil {
		return err
	}
	mounts, err := mountinfo.GetMounts(mountinfo.SingleEntryFilter(root.Path))
	if err != nil {
		return err
	}
	if root.FSRoot == "" {
		root.FSRoot = "/"
	}
	if len(mounts) != 1 || uint64(mounts[0].ID) != id ||
		mounts[0].Source != root.Source || mounts[0].FSType != root.FSType || mounts[0].Root != root.FSRoot {
		return fmt.Errorf("HostPath root %q does not match the configured backing mount", root.Path)
	}
	return nil
}

const directoryFlags = unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW

// Under an opted-in root publish a fully initialized leaf in one step.
// Keep legacy leaf-only mounts usable on filesystems without RENAME_NOREPLACE.
// In both cases only the mkdir winner may apply the requested attributes.
func createHostPathLeaf(parent int, name string, opts *runtime.HostPathCreateOptions, atomic bool) (retErr error) {
	child := name
	if atomic {
		tmp, err := os.MkdirTemp(fmt.Sprintf("/proc/self/fd/%d", parent), ".sandboxd-")
		if err != nil {
			return err
		}
		child = filepath.Base(tmp)
		defer func() {
			if retErr != nil {
				_ = unix.Unlinkat(parent, child, unix.AT_REMOVEDIR)
			}
		}()
	} else if err := unix.Mkdirat(parent, child, 0700); err != nil {
		return err
	}
	fd, err := unix.Openat2(parent, child, &unix.OpenHow{
		Flags: directoryFlags | unix.O_RDONLY, Resolve: unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH,
	})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Fchown(fd, int(opts.Uid), int(opts.Gid)); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, opts.Mode); err != nil {
		return err
	}
	if atomic {
		return unix.Renameat2(parent, child, parent, name, unix.RENAME_NOREPLACE)
	}
	return nil
}

// openHostDirectory returns the pinned source. With no policy the parent
// must already exist. For a configured root, every step stays on its mount.
func openHostDirectory(m *runtime.Mount, root *config.HostPathRoot) (int, error) {
	path := m.GetHostPath()
	base, relative := filepath.Split(path)
	if root != nil {
		base, relative = root.Path, strings.TrimPrefix(strings.TrimPrefix(path, root.Path), "/")
	}
	how := &unix.OpenHow{Flags: directoryFlags | unix.O_PATH, Resolve: unix.RESOLVE_NO_SYMLINKS}
	fd, err := unix.Openat2(unix.AT_FDCWD, base, how)
	if err != nil {
		return -1, err
	}
	if root != nil {
		if err := verifyHostPathRoot(fd, *root); err != nil {
			unix.Close(fd)
			return -1, err
		}
		how.Resolve |= unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH
	}
	if relative == "" {
		return fd, nil
	}
	parts := strings.Split(relative, "/")
	for i, part := range parts {
		next, err := unix.Openat2(fd, part, how)
		if errors.Is(err, unix.ENOENT) && m.CreateIfMissing {
			if i == len(parts)-1 && m.CreateOptions != nil {
				err = createHostPathLeaf(fd, part, m.CreateOptions, root != nil)
			} else {
				err = unix.Mkdirat(fd, part, 0755)
			}
			if err == nil || errors.Is(err, unix.EEXIST) {
				next, err = unix.Openat2(fd, part, how)
			}
		}
		unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("directory component %q: %w", part, err)
		}
		fd = next
	}
	return fd, nil
}

// Prepare each directory at its first creator's position. A consumer must
// not move a child's mkdir ahead of an explicit request for its parent.
// These groups reference the cloned mounts without reordering the RPC list.
func groupHostPaths(mounts []*runtime.Mount) [][]*runtime.Mount {
	groups := make([][]*runtime.Mount, len(mounts))
	byPath := make(map[string]int)
	for i, m := range mounts {
		if !m.GetCreateIfMissing() || m.Type != "bind" || m.GetHostPath() == "" {
			continue
		}
		if _, found := byPath[m.GetHostPath()]; !found {
			byPath[m.GetHostPath()] = i
			groups[i] = []*runtime.Mount{m}
		}
	}
	for i, m := range mounts {
		src, ok := m.GetSource().(*runtime.Mount_HostPath)
		if !ok {
			continue
		}
		if m.Type != "bind" {
			groups[i] = []*runtime.Mount{m}
			continue
		}
		// Only a validated creator establishes directory semantics. Preserve
		// ordinary file binds and never clean interior path components.
		path := src.HostPath
		if j, found := byPath[strings.TrimRight(path, "/")]; found && mounts[j].CreateIfMissing {
			if i != j {
				groups[j] = append(groups[j], m)
			}
		} else if j, found := byPath[path]; found {
			groups[j] = append(groups[j], m)
		} else {
			byPath[path] = i
			groups[i] = []*runtime.Mount{m}
		}
	}
	return slices.DeleteFunc(groups, func(group []*runtime.Mount) bool { return len(group) == 0 })
}

func (p *preparedFS) prepareHostPath(runtimeClass string, mounts ...*runtime.Mount) error {
	m := mounts[0]
	path := m.GetHostPath()
	var root *config.HostPathRoot
	for _, r := range p.manager.hostPathRoots {
		if underRoot(path, r.Path) || underRoot(filepath.Clean(path), r.Path) {
			if !cleanAbsolute(path) || m.Type != "bind" {
				return fmt.Errorf("expected a normalized directory bind: %w", errord.ErrInvalidArgument)
			}
			root = &r
			break
		}
	}
	if root == nil && !m.CreateIfMissing {
		return nil
	}
	fd, err := openHostDirectory(m, root)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, target := range mounts {
		if runtimeClass == config.RuntimeNameRunsc && m.CreateIfMissing {
			if err := normalizeRunscHostOptions(fd, target); err != nil {
				return err
			}
		}
		recursive := root == nil && slices.Contains(target.Options, "rbind")
		if err := p.stageHostPath(fd, target, recursive); err != nil {
			return err
		}
	}
	return nil
}

// Record the detached mount's identity before move_mount. A crash before
// attachment leaves at most an empty directory.
func (p *preparedFS) stageHostPath(fd int, m *runtime.Mount, recursive bool) error {
	flags := uint(unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC | unix.AT_EMPTY_PATH)
	if recursive {
		flags |= unix.AT_RECURSIVE
	}
	tree, err := unix.OpenTree(fd, "", flags)
	if err != nil {
		return fmt.Errorf("clone HostPath bind: %w", err)
	}
	defer unix.Close(tree)
	key, err := hostPathStageKey(tree, "")
	if err != nil {
		return err
	}
	dir := p.manager.hostPathStageDir
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := checkHostPathStageDir(dir); err != nil {
		return err
	}
	// IDs can be reused between a concurrent unmount and rmdir.
	stage, err := os.MkdirTemp(dir, "bind-"+key+"-")
	if err != nil {
		return err
	}
	if err := unix.MoveMount(tree, "", unix.AT_FDCWD, stage, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		_ = unix.Rmdir(stage)
		return fmt.Errorf("attach HostPath bind: %w", err)
	}
	p.hostPaths = append(p.hostPaths, stage)
	m.Source = &runtime.Mount_HostPath{HostPath: stage}
	return nil
}

func checkHostPathStageDir(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0077 != 0 || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("expected a private sandboxd-owned staging directory at %q", dir)
	}
	return nil
}

func hostPathMountID(fd int, path string, mask int) (uint64, error) {
	var st unix.Statx_t
	if err := unix.Statx(fd, path, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_DONT_SYNC, mask, &st); err != nil {
		return 0, err
	}
	if st.Mask&uint32(mask) == 0 {
		return 0, unix.EOPNOTSUPP
	}
	return st.Mnt_id, nil
}

// Linux 6.8 added mount IDs that are unique for the lifetime of a boot.
// Ordinary IDs are recyclable. Keep them for live cleanup on older kernels,
// but never trust them across a worker restart.
func hostPathStageKey(fd int, path string) (string, error) {
	id, err := hostPathMountID(fd, path, unix.STATX_MNT_ID_UNIQUE)
	if errors.Is(err, unix.EOPNOTSUPP) {
		id, err = hostPathMountID(fd, path, unix.STATX_MNT_ID)
		return strconv.FormatUint(id, 10), err
	}
	if err != nil {
		return "", err
	}
	boot, err := readHostBootID()
	if err != nil {
		return "", err
	}
	if boot == "" {
		return "", errors.New("host boot identity is empty")
	}
	return fmt.Sprintf("%d.%s", id, boot), nil
}

var hostPathStageName = regexp.MustCompile(`^bind-([0-9]+(\.[0-9a-f-]{36})?)-[0-9]+$`)

// Never sweep /run or descend into staged data. Only detach a matching,
// idle bind in the worker's own staging directory. Keep busy or replaced
// mounts for inspection. Rmdir also handles a crash before attachment.
func (m *fsManager) recoverHostPathStages() {
	dir := m.hostPathStageDir
	if dir == "" {
		return
	}
	if err := checkHostPathStageDir(dir); err != nil {
		if !os.IsNotExist(err) {
			logrus.WithError(err).Warn("skip untrusted HostPath staging directory")
		}
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		logrus.WithError(err).Warn("read HostPath staging directory")
		return
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "bind-") {
			removeHostPathStage(filepath.Join(dir, entry.Name()), 0)
		}
	}
}

func removeHostPathStage(path string, flags int) {
	match := hostPathStageName.FindStringSubmatch(filepath.Base(path))
	if match == nil {
		return
	}
	if flags == 0 {
		if unix.Rmdir(path) == nil {
			return
		}
		if match[2] == "" {
			logrus.Warnf("keep HostPath stage without a unique mount ID: %s", path)
			return
		}
	}
	key, err := hostPathStageKey(unix.AT_FDCWD, path)
	if err != nil || key != match[1] {
		logrus.Warnf("skip unverified HostPath stage %s", path)
		return
	}
	if err := unix.Unmount(path, flags|unix.UMOUNT_NOFOLLOW); err != nil {
		logrus.WithError(err).Warnf("keep HostPath stage %s", path)
		return
	}
	if err := unix.Rmdir(path); err != nil {
		logrus.WithError(err).Warnf("remove HostPath stage %s", path)
	}
}

// runsc appends this option itself on NFS and FUSE. Preserve one effective
// copy on start and restore, even when the caller couldn't stat the source.
func normalizeRunscHostOptions(fd int, m *runtime.Mount) error {
	const option = "disable_file_handle_sharing"
	if !slices.Contains(m.Options, option) {
		return nil
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if fs.Type == unix.AUTOFS_SUPER_MAGIC {
		return errors.New("unresolved autofs HostPath")
	}
	m.Options = slices.DeleteFunc(m.Options, func(s string) bool { return s == option })
	if fs.Type != unix.NFS_SUPER_MAGIC && fs.Type != unix.FUSE_SUPER_MAGIC {
		m.Options = append(m.Options, option)
	}
	return nil
}

func (p *preparedFS) releaseHostPaths() {
	for _, stage := range p.hostPaths {
		removeHostPathStage(stage, unix.MNT_DETACH)
	}
	p.hostPaths = nil
}
