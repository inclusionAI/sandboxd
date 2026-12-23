// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Keep these fields in sync with runsc checkpoint --copy-sources v1.
type copyCandidate struct {
	Role, Generation, Digest string
	Reader, Copier           fileID
	DirFD                    int
}
type copyProvider struct {
	Version    int
	Candidates []copyCandidate
	files      []*os.File
}

func (p *copyProvider) close() { closeFiles(p.files) }

// The marker was written on the publishing node. Check identities within
// that view, not by comparing inode numbers between independent mounts.
func (c *catalog) candidates(o owner, p *copyProvider) error {
	r := c.roots
	if err := c.verify(r.rw, &r.rwDev); err != nil {
		return err
	}
	p.Version = 1
	add := func(slot string, reader *imageRef, root bool) error {
		dir := c.hidden(slot)
		fd, err := openCheckpointSubdir(r.rw, &r.rwDev, filepath.Join(dir, "runsc"))
		if err != nil {
			if reader == nil && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		defer unix.Close(fd)
		a, err := prepareAutomaticImage(filepath.Join(dir, checkpointImageName))
		if err != nil {
			return err
		}
		defer a.close()
		actual, err := describe(slot, a)
		if err != nil {
			return err
		}
		if reader == nil {
			// The runtime may have switched to this head before an interrupted
			// online save returned. Only the Sentry can resolve that ambiguity.
			reader = &actual
		} else {
			var saved imageRef
			if err := readMember(a.dir, refFile, &saved); err != nil {
				return err
			}
			if !sameImage(saved, actual) || reader.Digest != actual.Digest || reader.Generation != actual.Generation {
				return errors.New("retained image changed")
			}
		}
		b := copyCandidate{Role: checkpointPagesName, Generation: actual.Generation, Digest: actual.Digest, Reader: reader.Pages, Copier: actual.Pages, DirFD: 3 + len(p.files)}
		if root {
			if reader.Root == nil || actual.Root == nil {
				return errors.New("missing retained root")
			}
			b.Role, b.Reader, b.Copier = "filestore-0", *reader.Root, *actual.Root
		}
		dup, err := unix.FcntlInt(uintptr(a.dir), unix.F_DUPFD_CLOEXEC, 3)
		if err != nil {
			return err
		}
		p.files = append(p.files, os.NewFile(uintptr(dup), dir))
		p.Candidates = append(p.Candidates, b)
		return nil
	}
	if o.Head != nil {
		if err := add(o.Head.Slot, o.Head, false); err != nil {
			return err
		}
	}
	if o.Origin != nil && o.Origin.Root != nil {
		if err := add(o.Origin.Slot, o.Origin, true); err != nil {
			return err
		}
	}
	for _, slot := range o.Writing {
		if slot != o.Stop {
			if err := add(slot, nil, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *catalog) stopping(id string) (bool, error) {
	var o owner
	if err := readRecord(c.ownerPath(id), &o); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if o.ID != id {
		return false, errors.New("checkpoint owner mismatch")
	}
	return o.Stop != "", o.validate()
}

func (c *Client) hasStopIntent(id string) (bool, error) {
	state, err := c.loadState(id)
	if err != nil {
		return false, err
	}
	dir := state.Sandbox.CheckpointRecovery
	if dir == "" {
		return false, errors.New("missing automatic recovery directory")
	}
	_, err = os.Lstat(filepath.Join(dir, "intent"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (c *Client) publishRetained(ctx context.Context, id, dest string, online bool, args []string) (retErr error) {
	store := c.Options.catalog
	if err := store.roots.checkCloneMount(dest); err != nil {
		return err
	}
	if underRoot(dest, store.store()) {
		return errors.New("private checkpoint destination")
	}
	previous, slot, err := store.reserve(id, !online)
	if err != nil {
		return err
	}
	dir := store.hidden(slot)
	final := filepath.Join(dir, "runsc")
	// A reservation with no completed output and no stopping intent is safe
	// to cancel after the CLI has exited. Retain all uncertain outcomes.
	defer func() {
		if retErr == nil || previous.Stop != "" {
			return
		}
		if _, err := os.Lstat(final); !errors.Is(err, os.ErrNotExist) {
			return
		}
		if !online {
			if pending, err := c.hasStopIntent(id); err != nil || pending {
				return
			}
		}
		retErr = errors.Join(retErr, store.transact(id, func(o *owner) error {
			if len(o.Writing) == 0 || o.Writing[len(o.Writing)-1] != slot {
				return errors.New("checkpoint reservation changed")
			}
			*o = previous
			return nil
		}))
	}()
	if err := os.Mkdir(dir, 0700); err != nil && !(previous.Stop != "" && errors.Is(err, os.ErrExist)) {
		return err
	}
	if err := fsyncDir(store.store()); err != nil {
		return err
	}
	ready := false
	if previous.Stop != "" {
		pending, err := c.hasStopIntent(id)
		if err != nil {
			return err
		}
		if !pending {
			if _, err := os.Lstat(final); err == nil {
				ready = true
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if !ready {
		var p copyProvider
		defer p.close()
		if err := store.candidates(previous, &p); err != nil {
			return err
		}
		spec, err := json.Marshal(p)
		if err != nil {
			return err
		}
		args = append(args, "--copy-sources="+string(spec), "--image-path", dir, id)
		cmd := exec.CommandContext(ctx, c.Binary, args...)
		cmd.WaitDelay = time.Second
		cmd.ExtraFiles = p.files
		if output, err := cmd.CombinedOutput(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("retained checkpoint %s: %w: %s", id, err, strings.TrimSpace(string(output)))
		}
	}
	ref, err := store.expose(slot, dest)
	if err != nil {
		return err
	}
	return store.promote(id, ref)
}
