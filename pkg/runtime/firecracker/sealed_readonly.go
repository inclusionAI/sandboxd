// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Pin metadata only. Using O_PATH avoids warming the RAM file and keeps the
// identity valid if the public name is replaced while the bridge is pinning.
func openSealedSource(path string) (*os.File, error) {
	return os.OpenFile(path, unix.O_PATH|unix.O_NOFOLLOW, 0)
}

func openReadonlyScratch(path, writableRoot string) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("open sealed read-only scratch %q: %w", path, err)
	}
	dir := os.NewFile(uintptr(fd), path)
	var ro, rw unix.Stat_t
	if err := unix.Fstat(fd, &ro); err != nil {
		dir.Close()
		return nil, err
	}
	if err := unix.Stat(writableRoot, &rw); err != nil {
		dir.Close()
		return nil, err
	}
	if err := checkSealedClientMounts(uint64(ro.Dev), uint64(rw.Dev)); err != nil {
		dir.Close()
		return nil, fmt.Errorf("sealed read-only scratch %q: %w", path, err)
	}
	return dir, nil
}

func checkSealedClientMounts(roDev, rwDev uint64) error {
	// A read-only bind shares the writable FUSE connection. Its reads can
	// still trigger client-side metadata compaction on the publication path.
	if roDev == rwDev {
		return errors.New("requires an independent read-only client; both scratch paths share the same filesystem device")
	}
	return nil
}

// The bridge created an exclusive random 128-bit per-attempt directory on
// the writable mount. Resolving its fresh name through the independent view
// proves that the two roots share a live namespace. Inode numbers alone can
// collide across volumes; device numbers differ across separate FUSE clients.
func openSealedMemoryView(source *os.File, rwPrivate string, roRoot *os.File, size int64) (*os.File, error) {
	rel := filepath.Join(filepath.Base(rwPrivate), "base", firecrackerCheckpointMemoryName)
	rwPath := filepath.Join(rwPrivate, "base", firecrackerCheckpointMemoryName)
	original, err := source.Stat()
	if err != nil {
		return nil, err
	}
	pin, err := os.Lstat(rwPath)
	if err != nil {
		return nil, err
	}
	if !original.Mode().IsRegular() || !pin.Mode().IsRegular() || !os.SameFile(original, pin) || pin.Size() != size {
		return nil, errors.New("sealed writable RAM pin does not match the source memory")
	}
	fd, err := unix.Openat2(int(roRoot.Fd()), rel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("open sealed RAM pin through read-only scratch: %w", err)
	}
	view := os.NewFile(uintptr(fd), filepath.Join(roRoot.Name(), rel))
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		view.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != size || st.Ino != pin.Sys().(*syscall.Stat_t).Ino {
		view.Close()
		return nil, errors.New("sealed read-only RAM pin does not match the writable pin")
	}
	return view, nil
}

// A native read-only JuiceFS client may advertise rw to the kernel while
// rejecting write opens with EROFS in its own metadata layer. Probe only
// the freshly pinned immutable file. Never create, truncate or write data.
func verifySealedReadOnlyAccess(root, view *os.File) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(view.Fd()), &fs); err != nil {
		return err
	}
	if fs.Flags&unix.ST_RDONLY != 0 {
		return nil
	}
	rel, err := filepath.Rel(root.Name(), view.Name())
	if err != nil {
		return err
	}
	fd, err := unix.Openat2(int(root.Fd()), rel, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS,
	})
	if err == nil {
		unix.Close(fd)
		return errors.New("sealed RAM pin is writable through the configured read-only client")
	}
	return sealedWriteProbeError(err)
}

func sealedWriteProbeError(err error) error {
	if !errors.Is(err, unix.EROFS) {
		return fmt.Errorf("confirm read-only access to the sealed RAM pin (expected EROFS): %w", err)
	}
	return nil
}
