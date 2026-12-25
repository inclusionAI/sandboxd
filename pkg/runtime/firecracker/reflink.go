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
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"syscall"

	"github.com/inclusionAI/sandboxd/pkg/errord"
)

// ioctlFICLONE clones an entire file into the destination file descriptor
// via copy-on-write reflinks on filesystems that support them (XFS, Btrfs).
const ioctlFICLONE = 0x40049409

// cloneFileIoctl is the raw reflink entry point, replaceable in tests to
// exercise the fallback path on reflink-capable filesystems.
var cloneFileIoctl = func(destination, source *os.File) error {
	// The ioctl takes the source file descriptor as its argument.
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		destination.Fd(),
		uintptr(ioctlFICLONE),
		uintptr(source.Fd()),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// statfsFile queries filesystem statistics for an open file descriptor,
// replaceable in tests to exercise fallback space rejection deterministically.
var statfsFile = func(file *os.File, stat *syscall.Statfs_t) error {
	return syscall.Fstatfs(int(file.Fd()), stat)
}

// cloneFile creates dst as a copy of src, preferring a copy-on-write reflink
// (FICLONE) so that unchanged extents are shared and the copy costs O(changed)
// disk space instead of O(file). Reflink support is an optimization, never a
// correctness requirement: on any filesystem or kernel that rejects the ioctl
// the function falls back to a full copy and reports reflinked=false. The
// destination is fsynced before the call returns.
func cloneFile(sourcePath, destinationPath string) (reflinked bool, retErr error) {
	return cloneFileOpts(sourcePath, destinationPath, true)
}

// cloneFileNoSync is cloneFile without the destination fsync, for callers
// that intentionally leave the clone in the page cache. Syncing inside the
// clone is not free: an fsync on the destination can wait behind unrelated
// dirty writeback on the same filesystem, which is exactly the checkpoint
// latency this variant exists to avoid.
func cloneFileNoSync(sourcePath, destinationPath string) (reflinked bool, retErr error) {
	return cloneFileOpts(sourcePath, destinationPath, false)
}

func cloneFileOpts(
	sourcePath, destinationPath string, sync bool,
) (reflinked bool, retErr error) {
	source, err := os.Open(sourcePath)
	if err != nil {
		return false, fmt.Errorf("open reflink source %s: %w", sourcePath, err)
	}
	defer source.Close()

	destination, err := os.OpenFile(
		destinationPath,
		os.O_CREATE|os.O_EXCL|os.O_WRONLY,
		0600,
	)
	if err != nil {
		return false, wrapStorageSpaceError("create reflink destination "+destinationPath, err)
	}
	defer func() {
		if retErr == nil && sync {
			if syncErr := destination.Sync(); syncErr != nil {
				retErr = errors.Join(retErr, wrapStorageSpaceError(
					"sync reflink destination "+destinationPath,
					syncErr,
				))
			}
		}
		if closeErr := destination.Close(); closeErr != nil {
			retErr = errors.Join(retErr, wrapStorageSpaceError(
				"close reflink destination "+destinationPath,
				closeErr,
			))
		}
		if retErr != nil {
			reflinked = false
			if rmErr := os.Remove(destinationPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				retErr = errors.Join(retErr, fmt.Errorf("remove failed reflink destination %s: %w", destinationPath, rmErr))
			}
		}
	}()

	if err := cloneFileIoctl(destination, source); err == nil {
		return true, nil
	} else if !isReflinkUnsupported(err) {
		return false, wrapStorageSpaceError(fmt.Sprintf("reflink %s to %s", sourcePath, destinationPath), err)
	}

	// Filesystem-level reflink unavailable: degrade to a full copy. Verify the
	// destination filesystem has enough unscaled physical free space for the
	// full source size before writing so non-reflink restores fail fast with
	// ResourceExhausted instead of copying until ENOSPC.
	if err := checkCloneFallbackSpace(source, sourcePath, destination, destinationPath); err != nil {
		return false, err
	}

	// The destination was created empty, so rewind it defensively before copying.
	if _, err := destination.Seek(0, io.SeekStart); err != nil {
		return false, fmt.Errorf("rewind reflink fallback destination: %w", err)
	}
	if _, err := io.Copy(destination, source); err != nil {
		return false, wrapStorageSpaceError(
			fmt.Sprintf("copy %s to %s after missing reflink support", sourcePath, destinationPath),
			err,
		)
	}
	return false, nil
}

func checkCloneFallbackSpace(
	source *os.File,
	sourcePath string,
	destination *os.File,
	destinationPath string,
) error {
	info, err := source.Stat()
	if err != nil {
		return fmt.Errorf("stat reflink source %s: %w", sourcePath, err)
	}
	return checkDestinationFreeSpace(destination, destinationPath, sourcePath, info.Size())
}

func checkDestinationFreeSpace(
	destination *os.File,
	destinationPath string,
	sourceLabel string,
	requiredBytes int64,
) error {
	if requiredBytes <= 0 {
		return nil
	}
	var stat syscall.Statfs_t
	if err := statfsFile(destination, &stat); err != nil {
		return fmt.Errorf("statfs destination %s: %w", destinationPath, err)
	}
	if stat.Bsize <= 0 {
		return fmt.Errorf("statfs destination %s returned invalid block size %d", destinationPath, stat.Bsize)
	}
	blockSize := uint64(stat.Bsize)
	availableBytes := uint64(math.MaxUint64)
	if stat.Bavail <= math.MaxUint64/blockSize {
		availableBytes = stat.Bavail * blockSize
	}
	need := uint64(requiredBytes)
	if availableBytes < need {
		return fmt.Errorf(
			"insufficient physical free space on destination filesystem for %s: need %d bytes, available %d bytes: %w",
			sourceLabel,
			need,
			availableBytes,
			errord.ErrResourceExhausted,
		)
	}
	return nil
}

func wrapStorageSpaceError(action string, err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return fmt.Errorf("%s: %w: %w", action, err, errord.ErrResourceExhausted)
	}
	return fmt.Errorf("%s: %w", action, err)
}

// isReflinkUnsupported reports whether the ioctl error means "reflinks are
// not available here" rather than a real I/O or permission failure. EINVAL
// covers non-regular or same-file sources on some kernels, ENOTTY covers
// filesystems without the ioctl at all, EPERM covers immutable or
// swap-backed inodes, EXDEV covers cross-filesystem clones.
func isReflinkUnsupported(err error) bool {
	for _, candidate := range []error{
		syscall.EOPNOTSUPP,
		syscall.ENOTSUP,
		syscall.EINVAL,
		syscall.ENOTTY,
		syscall.EPERM,
		syscall.EXDEV,
	} {
		if errors.Is(err, candidate) {
			return true
		}
	}
	return false
}
