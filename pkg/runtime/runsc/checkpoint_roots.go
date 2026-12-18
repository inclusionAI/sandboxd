// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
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

func newCheckpointRoots(rw, ro string) (checkpointRoots, error) {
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
	*dev = uint64(st.Dev)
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
	read, err := mapRoot(path, r.rw, r.ro)
	if err != nil || !underRoot(read, r.ro) {
		return read, err
	}
	write, err := mapRoot(read, r.ro, r.rw)
	if err != nil {
		return "", err
	}
	rw, err := openCheckpointDir(write, &r.rwDev)
	if err != nil {
		return "", err
	}
	defer unix.Close(rw)
	ro, err := openCheckpointDir(read, &r.roDev)
	if err != nil {
		return "", err
	}
	defer unix.Close(ro)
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
	if !underRoot(dir, r.rw) || filepath.Clean(dir) != dir {
		return errors.New("mapped checkpoint path must remain under checkpoint_rw_root")
	}
	fd, err := openCheckpointDir(dir, &r.rwDev)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}
