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

	"golang.org/x/sync/errgroup"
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

// The public path is a set of hard links, never a chain of parent paths.
// Verify every link on the reader's own mount. The reader needs no access
// to the writable client, including during concurrent public path reuse.
func (c *catalog) acquire(id string, a *automaticImage) error {
	return c.transact(id, func(o *owner) error {
		if o.Origin != nil || o.Head != nil || len(o.Writing) > 0 {
			return errors.New("checkpoint owner is already active")
		}
		r := c.roots
		if err := c.verify(r.ro, &r.roDev); err != nil {
			return err
		}
		var recorded imageRef
		if err := readMember(a.dir, refFile, &recorded); err != nil {
			return err
		}
		ref, err := describe(recorded.Slot, a)
		if err != nil {
			return err
		}
		if recorded.Generation != ref.Generation || recorded.Digest != ref.Digest {
			return errors.New("checkpoint generation mismatch")
		}
		hidden, err := openCheckpointSubdir(r.ro, &r.roDev, filepath.Join(r.ro, imageStore, ref.Slot, "runsc"))
		if err != nil {
			return err
		}
		defer unix.Close(hidden)
		for i, f := range a.files {
			st, err := checkpointFileStat(hidden, f.Name())
			if err != nil {
				return err
			}
			v, err := identityOf(f)
			if err != nil {
				return err
			}
			if v != (fileID{uint64(st.Dev), st.Ino, st.Size}) || st.Size != a.info[i].Size() {
				return fmt.Errorf("retained checkpoint member %q changed", f.Name())
			}
		}
		if err := sameCheckpointFile(hidden, a.dir, refFile, false); err != nil {
			return err
		}
		o.Origin = &ref
		o.Head = &ref
		return nil
	})
}

// expose installs the public runsc directory after the immutable files
// and the reference have reached durable storage. A failed attempt leaves
// its reservation in place until retry, supersession or sandbox teardown.
func (c *catalog) expose(slot, dest string) (imageRef, error) {
	var zero imageRef
	r := c.roots
	if !validKey(slot) || underRoot(dest, c.store()) {
		return zero, errors.New("invalid publication target")
	}
	if err := r.checkCloneMount(dest); err != nil {
		return zero, err
	}
	dir := c.hidden(slot)
	a, err := openAutomaticImage(filepath.Join(dir, checkpointImageName), false)
	if err != nil {
		return zero, err
	}
	defer a.close()
	ref, err := describe(slot, a)
	if err != nil {
		return zero, err
	}
	hidden := filepath.Join(dir, "runsc")
	tmp, err := os.MkdirTemp(dest, ".runsc-link-")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(tmp)
	stage, err := os.Open(tmp)
	if err != nil {
		return zero, err
	}
	defer stage.Close()

	// The immutable members and their reference are independent until
	// publication. Join both paths before syncing and renaming the stage.
	var group errgroup.Group
	group.Go(func() error {
		if err := ensureReference(hidden, ref); err != nil {
			return err
		}
		return unix.Linkat(a.dir, refFile, int(stage.Fd()), refFile, 0)
	})
	group.Go(func() error {
		for _, f := range a.files {
			if err := unix.Linkat(a.dir, f.Name(), int(stage.Fd()), f.Name(), 0); err != nil {
				return err
			}
		}
		return nil
	})
	if err := group.Wait(); err != nil {
		return zero, err
	}
	if err := stage.Sync(); err != nil {
		return zero, err
	}
	if err := os.Rename(tmp, filepath.Join(dest, "runsc")); err != nil {
		return zero, err
	}
	if err := fsyncDir(dest); err != nil {
		return zero, err
	}
	return ref, nil
}

func ensureReference(hidden string, ref imageRef) error {
	marker := filepath.Join(hidden, refFile)
	if _, err := os.Lstat(marker); errors.Is(err, os.ErrNotExist) {
		return writeRecord(marker, ref)
	} else if err != nil {
		return err
	}
	var saved imageRef
	if err := readRecord(marker, &saved); err != nil {
		return err
	}
	if !sameImage(saved, ref) {
		return errors.New("publication record changed")
	}
	return nil
}

func sameImage(a, b imageRef) bool {
	if a.Slot != b.Slot || a.Digest != b.Digest || a.Generation != b.Generation || a.Pages.Ino != b.Pages.Ino || a.Pages.Size != b.Pages.Size {
		return false
	}
	if a.Root == nil || b.Root == nil {
		return a.Root == nil && b.Root == nil
	}
	return a.Root.Ino == b.Root.Ino && a.Root.Size == b.Root.Size
}
