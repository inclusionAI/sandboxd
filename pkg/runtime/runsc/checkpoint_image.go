// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"

	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"golang.org/x/sys/unix"
)

// Read just the member table needed to open and retain descriptors in
// restore order. runsc validates resource identities, offsets and content.
type automaticManifest struct {
	Version    int
	Generation string
	Pages      int64 `json:"pages_bytes"`
	Filestores []struct {
		File string
		Size int64 `json:"size_bytes"`
	}
}

func (a *automaticImage) readManifest() error {
	size := a.info[0].Size()
	if size <= 0 || size > 1<<20 {
		return errors.New("invalid automatic manifest size")
	}
	b, err := io.ReadAll(io.NewSectionReader(a.files[0], 0, size))
	if err != nil {
		return err
	}
	m := &a.manifest
	if err := json.Unmarshal(b, m); err != nil {
		return err
	}
	if int64(len(b)) != size || m.Version != 2 || m.Generation == "" || len(m.Filestores) > maxFileBackedTmpfsMounts+1 {
		return errors.New("invalid incremental filestores-v2 manifest")
	}
	for i, store := range m.Filestores {
		if store.File != fmt.Sprintf("filestore-%d", i) {
			return errors.New("invalid checkpoint filestore name")
		}
	}
	a.digest = fmt.Sprintf("%x", sha256.Sum256(b))
	return nil
}

func describe(slot string, a *automaticImage) (imageRef, error) {
	if !validKey(slot) || len(a.files) != 4+len(a.manifest.Filestores) {
		return imageRef{}, errors.New("invalid automatic checkpoint members")
	}
	pages, err := identityOf(a.files[3])
	if err != nil {
		return imageRef{}, err
	}
	ref := imageRef{Slot: slot, Generation: a.manifest.Generation, Digest: a.digest, Pages: pages, Filestores: make([]fileID, len(a.manifest.Filestores))}
	for i, f := range a.files[4:] {
		ref.Filestores[i], err = identityOf(f)
		if err != nil {
			return imageRef{}, err
		}
	}
	return ref, nil
}

func (c *checkpointViews) readBinding(root string, dev *uint64, slot string, v *binding) error {
	if !validKey(slot) {
		return errors.New("invalid artifact ID")
	}
	dir, err := openCheckpointDir(root, dev)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	name := filepath.Join("artifacts", slot, refFile)
	fd, err := unix.Openat2(dir, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: checkpointResolve})
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := identityOf(f)
	if err != nil {
		return err
	}
	if st.Size <= 0 || st.Size > 1<<20 {
		return errors.New("invalid reference length")
	}
	b, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	if err != nil {
		return err
	}
	if int64(len(b)) != st.Size {
		return errors.New("unstable checkpoint declaration")
	}
	if err := json.Unmarshal(b, v); err != nil {
		return err
	}
	if v.Version != 1 || v.Scope != "fs:"+c.namespace || v.Output != slot || v.Image.Slot != slot || v.Execution == "" || v.Retained == nil || v.Released == nil {
		return errors.New("checkpoint declaration mismatch")
	}
	return nil
}

func (c *checkpointViews) acquire(id, path string, a *automaticImage) error {
	if !validArtifact(c.roots.ro, path) {
		return errors.New("invalid checkpoint origin")
	}
	if err := c.verify(c.roots.ro); err != nil {
		return err
	}
	var marked binding
	if err := c.readBinding(c.roots.ro, &c.roots.roDev, filepath.Base(path), &marked); err != nil {
		return err
	}
	ref, err := describe(filepath.Base(path), a)
	if err != nil {
		return err
	}
	if marked.Image.Generation != ref.Generation || marked.Image.Digest != ref.Digest || len(marked.Image.Filestores) != len(ref.Filestores) {
		return errors.New("checkpoint generation mismatch")
	}
	if _, err := os.Lstat(c.path(id)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("existing checkpoint inputs")
	}
	return writeRecord(c.path(id), inputs{ID: id, Origin: &ref, Head: &ref})
}

func (c *checkpointViews) finish(in inputs, dir string) error {
	a, err := openAutomaticImage(filepath.Join(dir, checkpointImageName), false)
	if err != nil {
		return err
	}
	defer a.close()
	ref, err := describe(filepath.Base(dir), a)
	if err != nil {
		return err
	}
	record := binding{Image: ref, CheckpointDependencies: runtimecore.CheckpointDependencies{
		Version: 1, Execution: in.ID, Scope: "fs:" + c.namespace, Output: ref.Slot,
		Retained: []string{}, Released: []string{}, DeferredReclamation: true,
	}}
	// Only the handler knows which descriptors may still serve live faults.
	// Naming a replacement explicitly keeps unresolved reservations untouched.
	if in.Stop == "" {
		if in.Origin != nil {
			record.Retained = append(record.Retained, in.Origin.Slot)
		}
		record.Retained = append(record.Retained, ref.Slot)
		if in.Head != nil && (in.Origin == nil || in.Head.Slot != in.Origin.Slot) {
			record.Released = append(record.Released, in.Head.Slot)
		}
	}
	path := filepath.Join(dir, refFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := writeRecord(path, record); err != nil {
			return err
		}
	} else {
		var existing binding
		if err := c.readBinding(c.roots.rw, &c.roots.rwDev, ref.Slot, &existing); err != nil {
			return err
		}
		if !reflect.DeepEqual(record, existing) {
			return errors.New("checkpoint binding changed")
		}
		// A previous attempt may have renamed the marker but failed to
		// synchronize its parent.
		if err := fsyncDir(filepath.Dir(path)); err != nil {
			return err
		}
	}
	if in.Stop != "" {
		// Preserve the original inputs for an identical replay after a crash
		// or failed outer sync. A stopped execution needs no new head.
		return nil
	}
	in.Head = &ref
	return writeRecord(c.path(in.ID), in)
}
