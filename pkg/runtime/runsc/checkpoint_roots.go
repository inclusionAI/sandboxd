// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
		// The direct restore RPC bypasses runsc's CLI layout check. A
		// dangling link occupies the reserved name just like a regular file.
		var full, incremental bool
		for _, entry := range entries {
			if sub == "" {
				switch entry.Name() {
				case "runsc":
					incremental = true
				case checkpointImageName, filestoreDirectoryName:
					full = true
				}
				if full && incremental {
					return errors.New("mixed full and incremental checkpoint layouts")
				}
			}
			if entry.Name() == "incremental.json" {
				return errors.New("legacy incremental.json checkpoint requires the original sandboxd and runsc pair")
			}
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
