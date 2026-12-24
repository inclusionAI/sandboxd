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
	Version     int
	VerifyDirFD int
	Candidates  []copyCandidate
	files       []*os.File
}

func (p *copyProvider) close() { closeFiles(p.files) }

// The marker was written on the publishing node. Check identities within
// that view, not by comparing inode numbers between independent mounts.
func (c *checkpointViews) candidates(o inputs, p *copyProvider) error {
	r := c.roots
	if err := c.verify(r.rw); err != nil {
		return err
	}
	p.Version = 1
	// A freshly restored sandbox has one generation for both resources.
	// Reuse its checked directory and marker, but validate each member.
	type sourceDir struct {
		index int
		ref   imageRef
	}
	opened := make(map[string]sourceDir, 2)
	add := func(slot string, reader *imageRef, root bool) error {
		dir := artifactPath(r.rw, slot)
		entry, ok := opened[slot]
		if !ok {
			fd, err := openCheckpointSubdir(r.rw, &r.rwDev, filepath.Join(dir, "runsc"))
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			var marker binding
			if err := readMember(fd, refFile, &marker); err != nil {
				return err
			}
			if marker.Scope != c.namespace {
				return errors.New("copy source scope changed")
			}
			actual := marker.imageRef
			dup, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			entry = sourceDir{len(p.files), actual}
			opened[slot] = entry
			p.files = append(p.files, os.NewFile(uintptr(dup), dir))
		}
		actual := entry.ref
		if reader == nil || actual.Slot != slot || actual.Generation != reader.Generation || actual.Digest != reader.Digest {
			return errors.New("retained image changed")
		}
		fd := int(p.files[entry.index].Fd())
		b := copyCandidate{Role: checkpointPagesName, Generation: actual.Generation, Digest: actual.Digest, Reader: reader.Pages, Copier: actual.Pages, DirFD: 3 + entry.index}
		if root {
			if reader.Root == nil || actual.Root == nil {
				return errors.New("missing retained root")
			}
			b.Role, b.Reader, b.Copier = "filestore-0", *reader.Root, *actual.Root
		}
		st, err := checkpointFileStat(fd, b.Role)
		if err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino != b.Copier.Ino || st.Size != b.Copier.Size || st.Size != b.Reader.Size {
			return errors.New("retained copy source changed")
		}
		b.Copier.Dev = uint64(st.Dev)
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
	return nil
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

func (c *Client) publishRetained(ctx context.Context, id, dest string, online bool, args []string) error {
	store := c.Options.views
	if !validArtifact(store.roots.rw, dest) {
		return errors.New("invalid checkpoint destination")
	}
	in, err := store.load(id)
	if err != nil {
		return err
	}
	slot := filepath.Base(dest)
	if in.Stop != "" {
		if online || slot != in.Stop {
			return errors.New("retry the reserved stopping checkpoint")
		}
		pending, err := c.hasStopIntent(id)
		if err != nil {
			return err
		}
		if !pending {
			if _, err := os.Lstat(filepath.Join(dest, "runsc")); err == nil {
				return store.finish(in, dest)
			}
		}
	}
	var p copyProvider
	defer p.close()
	if err := store.candidates(in, &p); err != nil {
		return err
	}
	r := store.roots
	ro, err := openCheckpointSubdir(r.ro, &r.roDev, artifactPath(r.ro, slot))
	if err != nil {
		return err
	}
	p.VerifyDirFD = 3 + len(p.files)
	p.files = append(p.files, os.NewFile(uintptr(ro), "verification"))
	spec, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if !online && in.Stop == "" {
		in.Stop = slot
		if err := writeRecord(store.path(id), in); err != nil {
			return err
		}
	}
	args = append(args, "--copy-sources="+string(spec), "--image-path", dest, id)
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.WaitDelay = time.Second
	cmd.ExtraFiles = p.files
	if output, err := cmd.CombinedOutput(); err != nil {
		if !online && ctx.Err() == nil {
			if pending, e := c.hasStopIntent(id); e == nil && !pending {
				if _, e := os.Lstat(filepath.Join(dest, "runsc")); errors.Is(e, os.ErrNotExist) {
					in.Stop = ""
					err = errors.Join(err, writeRecord(store.path(id), in))
				}
			}
		}
		return fmt.Errorf("checkpoint %s: %w: %s", id, errors.Join(err, ctx.Err()), strings.TrimSpace(string(output)))
	}
	return store.finish(in, dest)
}
