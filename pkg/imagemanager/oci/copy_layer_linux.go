//go:build linux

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

package oci

import (
	"context"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func copyLayerFileContents(ctx context.Context, target, source *os.File) error {
	switch err := unix.IoctlFileClone(int(target.Fd()), int(source.Fd())); err {
	case nil:
		return nil
	case unix.EINVAL, unix.ENOSYS, unix.ENOTTY, unix.EOPNOTSUPP, unix.EPERM, unix.EXDEV:
		_, err := io.Copy(target, &contextReader{ctx: ctx, reader: source})
		return err
	default:
		return err
	}
}
