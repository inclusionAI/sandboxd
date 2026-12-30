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

package main

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// Linux fs.h: _IOWR('X', 119/120, int), identical for amd64 and arm64.
const (
	freezeFilesystem = 0xc0045877
	thawFilesystem   = 0xc0045878
)

var writableFreeze struct {
	sync.Mutex
	frozen bool
}

func openWritableFilesystem() (*os.File, error) {
	state.mu.RLock()
	configured := state.configured
	state.mu.RUnlock()
	if !configured {
		return nil, errors.New("sandbox is not configured")
	}
	file, err := os.Open(containerOverlay)
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspect writable ext4 mount: %w", err)
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC {
		_ = file.Close()
		return nil, errors.New("writable layer is not an ext4 mount")
	}
	return file, nil
}

func checkWritableFilesystem() error {
	file, err := openWritableFilesystem()
	if err != nil {
		return err
	}
	return file.Close()
}

func setWritableFilesystemFrozen(freeze bool) error {
	writableFreeze.Lock()
	defer writableFreeze.Unlock()
	file, err := openWritableFilesystem()
	if err != nil {
		return err
	}
	defer file.Close()
	if writableFreeze.frozen == freeze {
		return nil
	}
	op := uint(thawFilesystem)
	if freeze {
		if err := unix.Syncfs(int(file.Fd())); err != nil {
			return fmt.Errorf("sync writable layer before freezing: %w", err)
		}
		op = freezeFilesystem
	}
	if err := unix.IoctlSetPointerInt(int(file.Fd()), op, 0); err != nil {
		return fmt.Errorf("set writable layer frozen=%t: %w", freeze, err)
	}
	writableFreeze.frozen = freeze
	return nil
}
