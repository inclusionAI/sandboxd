// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf8"

	"github.com/google/uuid"
	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"google.golang.org/grpc/metadata"
)

// Only the live caller that reserved this private directory on this mount
// may consume an inventory. It is never persisted for later replay.
type inventoryBuilder struct {
	root    string
	initial os.FileInfo
	result  *runtime.CheckpointInventoryV1
}

func newInventory(ctx context.Context, d *checkpointDirectory, id string) *inventoryBuilder {
	headers := metadata.ValueFromIncomingContext(ctx, "x-checkpoint-inventory-v1")
	attempts := metadata.ValueFromIncomingContext(ctx, "x-checkpoint-attempt-v1")
	if len(attempts) != 1 || len(headers) != 1 || d.initial == nil || d.initial.Mode().Perm()&0077 != 0 {
		return nil
	}
	attempt, err := uuid.Parse(attempts[0])
	if err != nil || attempt == uuid.Nil || attempt.String() != attempts[0] {
		return nil
	}
	st, ok := d.initial.Sys().(*syscall.Stat_t)
	if !ok || headers[0] != fmt.Sprintf("%d:%d", st.Dev, st.Ino) {
		return nil
	}
	return &inventoryBuilder{root: d.path, initial: d.initial, result: &runtime.CheckpointInventoryV1{
		Attempt: attempts[0], Execution: id, Output: filepath.Base(d.path), Device: uint64(st.Dev),
	}}
}

// Reuse the walk's lstat. A valid but unrepresentable tree still gets the
// full synchronization barrier and the caller's ordinary seal path.
func (b *inventoryBuilder) add(path string, info os.FileInfo) {
	if b == nil || b.result == nil {
		return
	}
	inv := b.result
	name := ""
	if path != b.root {
		relative, err := filepath.Rel(b.root, path)
		if err != nil || !filepath.IsLocal(relative) {
			b.result = nil
			return
		}
		name = relative
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != inv.Device || st.Ino == 0 || len(inv.Entries) >= 512 || len(name) > 1024 || !utf8.ValidString(name) ||
		(!info.IsDir() && (st.Nlink != 1 || info.Size() < 0 || uint64(info.Size()) > math.MaxUint64-inv.SizeBytes)) {
		b.result = nil
		return
	}
	e := &runtime.CheckpointEntry{Path: name, Directory: info.IsDir(), Inode: st.Ino, MtimeNs: info.ModTime().UnixNano(), CtimeNs: st.Ctim.Nano()}
	if !info.IsDir() {
		e.SizeBytes = uint64(info.Size())
		inv.SizeBytes += e.SizeBytes
	}
	inv.Entries = append(inv.Entries, e)
	inv.EntryCount++
}

// Bind the complete declaration (execution, scope, output and runsc image
// generation) to this reply using the file already opened for sync.
func (b *inventoryBuilder) bind(file *os.File) {
	if b == nil || b.result == nil || file.Name() != filepath.Join(b.root, svc.CheckpointDependenciesFile) {
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(data) == 0 || len(data) > 65536 || uint64(len(data)) != b.result.Entries[len(b.result.Entries)-1].SizeBytes {
		b.result = nil
		return
	}
	sum := sha256.Sum256(data)
	b.result.DependenciesSha256 = sum[:]
}

func (b *inventoryBuilder) complete() *runtime.CheckpointInventoryV1 {
	if b == nil || b.result == nil || !b.result.TreeSynced || len(b.result.DependenciesSha256) != sha256.Size {
		return nil
	}
	return b.result
}
