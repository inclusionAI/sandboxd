// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/internal/util"
	"golang.org/x/sys/unix"
)

// checkpointRoots describes two independent clients of the same namespace.
// Keep the devices observed during the startup probe to detect mount loss.
type checkpointRoots struct {
	rw, ro       string
	rwDev, roDev uint64
}

func underRoot(path, root string) bool {
	return root != "" && (path == root || strings.HasPrefix(path, root+"/"))
}

func mapRoot(path, from, to string) (string, error) {
	if from == "" {
		return path, nil
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return "", fmt.Errorf("invalid checkpoint path %q", path)
	}
	if underRoot(path, from) {
		return to + strings.TrimPrefix(path, from), nil
	}
	return path, nil
}

func checkpointRootPaths(rw, ro string) (checkpointRoots, error) {
	var roots checkpointRoots
	if rw == "" && ro == "" {
		return roots, nil
	}
	for _, p := range []string{rw, ro} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return roots, errors.New("checkpoint_rw_root and checkpoint_ro_root must both be clean absolute non-root paths")
		}
	}
	if underRoot(rw, ro) || underRoot(ro, rw) {
		return roots, errors.New("checkpoint_rw_root and checkpoint_ro_root must be disjoint")
	}
	roots.rw, roots.ro = rw, ro
	return roots, nil
}

func newCheckpointRoots(rw, ro string) (checkpointRoots, error) {
	roots, err := checkpointRootPaths(rw, ro)
	if err != nil || roots.rw == "" {
		return roots, err
	}
	if err := roots.probe(); err != nil {
		return checkpointRoots{}, fmt.Errorf("verify runsc checkpoint roots %q and %q: %w", rw, ro, err)
	}
	return roots, nil
}

func openCheckpointDir(path string, dev *uint64) (int, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, fmt.Errorf("open directory %q: %w", path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if *dev != 0 && *dev != uint64(st.Dev) {
		unix.Close(fd)
		return -1, fmt.Errorf("checkpoint mount changed at %q", path)
	}
	if *dev == 0 {
		*dev = uint64(st.Dev)
	}
	return fd, nil
}

// openCheckpointSubdir resolves fullPath from the verified checkpoint root
// descriptor using RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS so
// same-device sub-bind-mounts cannot bypass mount boundary checks.
func openCheckpointSubdir(rootPath string, dev *uint64, fullPath string) (int, error) {
	if !underRoot(fullPath, rootPath) || filepath.Clean(fullPath) != fullPath {
		return -1, fmt.Errorf("path %q escapes checkpoint root %q", fullPath, rootPath)
	}
	rootFD, err := openCheckpointDir(rootPath, dev)
	if err != nil {
		return -1, err
	}
	if fullPath == rootPath {
		return rootFD, nil
	}
	rel := strings.TrimPrefix(fullPath, rootPath+"/")
	fd, err := unix.Openat2(rootFD, rel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: checkpointResolve,
	})
	unix.Close(rootFD)
	if err != nil {
		return -1, fmt.Errorf("open directory %q: %w", fullPath, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if *dev != 0 && *dev != uint64(st.Dev) {
		unix.Close(fd)
		return -1, fmt.Errorf("checkpoint mount changed at %q", fullPath)
	}
	return fd, nil
}

const checkpointResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS

// Prove namespace identity with a fresh empty file created only through RW.
// Unrelated volumes can have identical inode numbers. A bind shares the
// writable FUSE client and can still compact data on read.
func (r *checkpointRoots) probe() (retErr error) {
	rw, err := openCheckpointDir(r.rw, &r.rwDev)
	if err != nil {
		return err
	}
	defer unix.Close(rw)
	ro, err := openCheckpointDir(r.ro, &r.roDev)
	if err != nil {
		return err
	}
	defer unix.Close(ro)
	if r.rwDev == r.roDev {
		return errors.New("requires an independent read-only client; both checkpoint roots share the same filesystem device")
	}
	name := ".sandboxd-probe-" + uuid.NewString()
	fd, err := unix.Openat(rw, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("create checkpoint_rw_root probe: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, unix.Unlinkat(rw, name, 0)) }()
	if err := unix.Close(fd); err != nil {
		return err
	}
	if err := sameCheckpointFile(rw, ro, name, false); err != nil {
		return fmt.Errorf("checkpoint roots must expose the same directory: %w", err)
	}
	return verifyCheckpointReadOnly(ro, name)
}

func verifyCheckpointReadOnly(ro int, name string) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(ro, &fs); err != nil {
		return err
	}
	if fs.Flags&unix.ST_RDONLY != 0 {
		return nil
	}
	// Native JuiceFS --read-only can advertise rw to the kernel.
	fd, err := unix.Openat2(ro, name, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: checkpointResolve,
	})
	if err == nil {
		unix.Close(fd)
		return errors.New("checkpoint_ro_root is writable")
	}
	if !errors.Is(err, unix.EROFS) {
		return fmt.Errorf("confirm checkpoint_ro_root read-only access (expected EROFS): %w", err)
	}
	return nil
}

func checkpointFileStat(dir int, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := unix.Openat2(dir, name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: checkpointResolve,
	})
	if err != nil {
		return st, fmt.Errorf("resolve checkpoint file %q: %w", name, err)
	}
	defer unix.Close(fd)
	err = unix.Fstat(fd, &st)
	return st, err
}

func sameCheckpointFile(rw, ro int, name string, optional bool) error {
	src, srcErr := checkpointFileStat(rw, name)
	view, viewErr := checkpointFileStat(ro, name)
	if optional && errors.Is(srcErr, os.ErrNotExist) && errors.Is(viewErr, os.ErrNotExist) {
		return nil
	}
	if err := errors.Join(srcErr, viewErr); err != nil {
		return err
	}
	if src.Mode&unix.S_IFMT != unix.S_IFREG || view.Mode&unix.S_IFMT != unix.S_IFREG ||
		src.Ino != view.Ino || src.Size != view.Size {
		return fmt.Errorf("checkpoint views disagree on regular file %q", name)
	}
	return nil
}

// Validate both paths before handing the immutable generation to runsc.
// The value receiver keeps the mount checks local to each restore.
func (r checkpointRoots) restoreDir(path string) (string, error) {
	if r.rw == "" {
		return path, rejectIncomplete(path)
	}
	read, err := mapRoot(path, r.rw, r.ro)
	if err != nil {
		return "", err
	}
	if !underRoot(read, r.ro) || read == r.ro {
		return "", errors.New("restore outside configured checkpoint roots")
	}
	write, err := mapRoot(read, r.ro, r.rw)
	if err != nil {
		return "", err
	}
	if !underRoot(write, r.rw) || underRoot(write, filepath.Join(r.rw, ".sandboxd-pins")) {
		return "", errors.New("invalid restore root")
	}
	rw, err := openCheckpointSubdir(r.rw, &r.rwDev, write)
	if err != nil {
		return "", err
	}
	defer unix.Close(rw)
	ro, err := openCheckpointSubdir(r.ro, &r.roDev, read)
	if err != nil {
		return "", err
	}
	defer unix.Close(ro)
	for _, directory := range []string{read, write} {
		if err := rejectIncomplete(directory); err != nil {
			return "", err
		}
	}
	if err := sameCheckpointFile(rw, ro, checkpointImageName, false); err != nil {
		return "", err
	}
	for _, name := range []string{checkpointPagesName, checkpointPagesMetadataName, "incremental.json", "filestores/filestore-0", "filestores/filestores.json"} {
		if err := sameCheckpointFile(rw, ro, name, true); err != nil {
			return "", err
		}
	}
	return read, nil
}

// A different FUSE device may silently perform the inherited copy client-side.
func (r checkpointRoots) checkCloneMount(dir string) error {
	if r.rw == "" {
		return nil
	}
	if dir == r.rw || underRoot(dir, filepath.Join(r.rw, ".sandboxd-pins")) || !underRoot(dir, r.rw) || filepath.Clean(dir) != dir {
		return errors.New("mapped checkpoint path must remain under checkpoint_rw_root")
	}
	fd, err := openCheckpointSubdir(r.rw, &r.rwDev, dir)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func rejectIncomplete(dir string) error {
	for _, sub := range []string{"", filestoreDirectoryName} {
		path := filepath.Join(dir, sub)
		st, err := os.Lstat(path)
		if sub != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("expected checkpoint directory %s", path)
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Name() == "memory-delta.json" || strings.HasSuffix(entry.Name(), ".resume-publish.tmp") {
				// Even a dangling link is evidence of incomplete publication.
				if _, err := os.Lstat(filepath.Join(path, entry.Name())); err != nil {
					return err
				}
				return fmt.Errorf("incomplete checkpoint marker %s", entry.Name())
			}
		}
	}
	return nil
}

// Resolve every component from a checked mount. Never traverse a caller
// symlink when creating a pin or linking a public generation.
func (r checkpointRoots) makePin(pin string) error {
	fd, err := openCheckpointDir(r.rw, &r.rwDev)
	if err != nil {
		return err
	}
	defer func() { unix.Close(fd) }()
	for _, name := range strings.Split(strings.TrimPrefix(pin, r.rw+"/"), "/") {
		if name == "" || name == "." || name == ".." {
			return errors.New("invalid pin component")
		}
		if err := unix.Mkdirat(fd, name, 0700); err != nil && (name == filepath.Base(pin) || !errors.Is(err, unix.EEXIST)) {
			return err
		}
		child, err := unix.Openat2(fd, name, &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: checkpointResolve})
		if err != nil {
			return err
		}
		unix.Close(fd)
		fd = child
	}
	return fsyncDir(filepath.Dir(pin))
}

func (r checkpointRoots) linkPin(src, pin, name string, expected unix.Stat_t) error {
	if !underRoot(src, r.rw) || filepath.Clean(src) != src {
		return errors.New("pin source outside checkpoint root")
	}
	root, err := openCheckpointDir(r.rw, &r.rwDev)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	dir, err := unix.Openat2(root, strings.TrimPrefix(filepath.Dir(src), r.rw+"/"), &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: checkpointResolve})
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	dst, err := unix.Openat2(root, strings.TrimPrefix(pin, r.rw+"/"), &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: checkpointResolve})
	if err != nil {
		return err
	}
	defer unix.Close(dst)
	if err := unix.Linkat(dir, filepath.Base(src), dst, name, 0); err != nil {
		return err
	}
	got, err := checkpointFileStat(dst, name)
	if err != nil {
		return err
	}
	if got.Mode&unix.S_IFMT != unix.S_IFREG || got.Ino != expected.Ino || got.Size != expected.Size {
		return errors.New("checkpoint file changed while pinning")
	}
	return unix.Fsync(dst)
}

func (r checkpointRoots) pinOrigin(dir, pin string) error {
	view, err := r.restoreDir(dir)
	if err != nil {
		return err
	}
	if !underRoot(view, r.ro) {
		return errors.New("restore origin outside checkpoint roots")
	}
	ro, err := openCheckpointSubdir(r.ro, &r.roDev, view)
	if err != nil {
		return err
	}
	defer unix.Close(ro)
	for _, name := range []string{"filestores/filestore-0", checkpointPagesName} {
		st, err := checkpointFileStat(ro, name)
		if name == checkpointPagesName && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := r.linkPin(filepath.Join(dir, name), pin, filepath.Base(name), st); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(filepath.Join(view, "incremental.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := util.AtomicWriteFile(filepath.Join(pin, "incremental.json"), data, 0600); err != nil {
		return err
	}
	receipt, pages, err := openCompleteMemoryParent(pin)
	if err != nil {
		return err
	}
	if pages != nil {
		pages.Close()
	}
	if receipt.Generation == "" {
		return errors.New("missing generation")
	}
	return fsyncDir(pin)
}
