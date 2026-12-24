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

	"golang.org/x/sys/unix"
)

// describe binds a generation to the actual open files. Hash only the
// manifest. Reading all pages here would defeat demand restore.
func describe(slot string, a *automaticImage) (imageRef, error) {
	if !validKey(slot) || len(a.files) < 4 || len(a.files) > 5 {
		return imageRef{}, errors.New("invalid automatic checkpoint members")
	}
	size := a.info[0].Size()
	if size <= 0 || size > 1<<20 {
		return imageRef{}, errors.New("invalid automatic manifest size")
	}
	b, err := io.ReadAll(io.NewSectionReader(a.files[0], 0, size))
	if err != nil {
		return imageRef{}, err
	}
	var m struct {
		Generation string
		Pages      int64 `json:"pages_bytes"`
		Root       *struct{ File string }
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return imageRef{}, err
	}
	if m.Generation == "" || m.Pages != a.info[3].Size() || (m.Root != nil) != (len(a.files) == 5) || m.Root != nil && m.Root.File != "filestore-0" {
		return imageRef{}, errors.New("automatic manifest and members disagree")
	}
	ref := imageRef{Slot: slot, Generation: m.Generation, Digest: fmt.Sprintf("%x", sha256.Sum256(b))}
	ref.Pages, err = identityOf(a.files[3])
	if err != nil {
		return imageRef{}, err
	}
	if m.Root != nil {
		st, err := identityOf(a.files[4])
		if err != nil {
			return imageRef{}, err
		}
		ref.Root = &st
	}
	return ref, nil
}

func readMember(dir int, name string, v any) error {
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
	return json.Unmarshal(b, v)
}

func (c *checkpointViews) acquire(id, path string, a *automaticImage) error {
	if !validArtifact(c.roots.ro, path) {
		return errors.New("invalid checkpoint origin")
	}
	if err := c.verify(c.roots.ro); err != nil {
		return err
	}
	var marked binding
	if err := readMember(a.dir, refFile, &marked); err != nil {
		return err
	}
	ref, err := describe(filepath.Base(path), a)
	if err != nil {
		return err
	}
	if marked.Scope != c.namespace || marked.Slot != ref.Slot || marked.Generation != ref.Generation || marked.Digest != ref.Digest {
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
	record := binding{imageRef: ref, Scope: c.namespace}
	if in.Origin != nil {
		record.Origin = in.Origin.Slot
	}
	if in.Head != nil {
		record.Previous = in.Head.Slot
	}
	path := filepath.Join(dir, "runsc", refFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := writeRecord(path, record); err != nil {
			return err
		}
	} else {
		var existing binding
		if err := readMember(a.dir, refFile, &existing); err != nil {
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
