// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package nydus

import "golang.org/x/sys/unix"

func exchangeBlobDirs(tmp, dest string) error {
	return unix.RenamexNp(tmp, dest, unix.RENAME_SWAP)
}
