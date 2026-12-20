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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ExtraFiles[0] is fd 3 in the VMM. #11 persists this relative-to-process
// identity in the device state and reopens it in the restoring VMM.
const daxFDPath = "/proc/self/fd/3"
const daxFormat = "erofs-plain-noinline-v1"

var errDAXUnavailable = errors.New("Firecracker read-only pmem unavailable")

// A failed attempt may join the capability error with rollback errors. A
// second start under the same ID is safe only after complete cleanup.
func retryableDAXFailure(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, cause := range joined.Unwrap() {
			if !retryableDAXFailure(cause) {
				return false
			}
		}
		return true
	}
	return errors.Is(err, errDAXUnavailable)
}

type daxRootContract struct {
	Device       string `json:"device"`
	Format       string `json:"format"`
	VeritySHA256 string `json:"fsverity_sha256"`
	Size         int64  `json:"size"`
	ReadOnly     bool   `json:"read_only"`
}

func (d *daxRootContract) valid() bool {
	return d != nil && d.Device == "virtio-pmem" && d.Format == daxFormat && d.ReadOnly && isFirecrackerCompatDigest(d.VeritySHA256) && d.Size > 0 && d.Size%(2<<20) == 0
}

func openWarmDAXRoot(path string, allowed map[string]struct{}) (*os.File, *daxRootContract, error) {
	if len(allowed) == 0 {
		return nil, nil, errors.New("no prewarmed EROFS images configured")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	root, err := qualifyDAXRoot(f, allowed)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, root, nil
}

func qualifyDAXRoot(f *os.File, allowed map[string]struct{}) (*daxRootContract, error) {
	var st unix.Stat_t
	fd := int(f.Fd())
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	// Linux can hide residency for a non-owner. Do not accept those synthetic
	// all-resident results. Bound both the VA range and the bitmap allocation.
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Size <= 0 || st.Size > 16<<30 || st.Size%(2<<20) != 0 {
		return nil, errors.New("ineligible EROFS file type, owner or size")
	}
	var measurement struct {
		Algorithm, Size uint16
		Digest          [sha256.Size]byte
	}
	measurement.Size = sha256.Size
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.FS_IOC_MEASURE_VERITY, uintptr(unsafe.Pointer(&measurement))); errno != 0 {
		return nil, fmt.Errorf("measure fs-verity: %w", errno)
	}
	digest := hex.EncodeToString(measurement.Digest[:])
	if _, ok := allowed[digest]; !ok || measurement.Algorithm != 1 || measurement.Size != sha256.Size {
		return nil, errors.New("unapproved fs-verity identity")
	}
	pages, err := unix.Mmap(fd, 0, int(st.Size), unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		return nil, err
	}
	defer unix.Munmap(pages)
	vec := make([]byte, (len(pages)-1)/os.Getpagesize()+1)
	_, _, errno := unix.Syscall(unix.SYS_MINCORE, uintptr(unsafe.Pointer(&pages[0])), uintptr(len(pages)), uintptr(unsafe.Pointer(&vec[0])))
	runtime.KeepAlive(pages)
	if errno != 0 {
		return nil, errno
	}
	for _, v := range vec {
		if v&1 == 0 {
			return nil, errors.New("EROFS backing is not fully resident")
		}
	}
	return &daxRootContract{"virtio-pmem", daxFormat, digest, st.Size, true}, nil
}

func (p *firecrackerStoragePlan) useDAX(root *daxRootContract) {
	p.daxRoot = root
	p.rootDrive.Pmem = true
	p.rootDrive.Path = daxFDPath
	p.configure.RootDevice = "/dev/pmem0"
	p.configure.RootFSType = "erofs-dax"
	p.configure.OverlayDevice = firecrackerGuestBlockDevice(0)
	next := 1
	for i := range p.configure.Mounts {
		m := &p.configure.Mounts[i]
		if m.Device != "" {
			m.Device = firecrackerGuestBlockDevice(next)
			next++
		}
	}
}
