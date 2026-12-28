// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/metadata"
)

func retainedMounts(rw, ro string, extra []string) (*checkpointViews, error) {
	for _, arg := range extra {
		if strings.HasPrefix(arg, "--checkpoint-pin-dir=") {
			return nil, errors.New("retained checkpoints cannot use shared runtime pins")
		}
	}
	r, err := checkpointRootPaths(rw, ro)
	if err != nil {
		return nil, err
	}
	for _, v := range []struct {
		path string
		dev  *uint64
	}{{rw, &r.rwDev}, {ro, &r.roDev}} {
		fd, err := openCheckpointDir(v.path, v.dev)
		if err != nil {
			return nil, err
		}
		defer unix.Close(fd)
		if v.path == ro {
			if err := verifyCheckpointReadOnly(fd, "store-scope"); err != nil {
				return nil, err
			}
		}
	}
	if r.rwDev == r.roDev {
		return nil, errors.New("independent checkpoint clients required")
	}
	scope, err := readScope(ro)
	if err != nil {
		return nil, err
	}
	c := &checkpointViews{roots: r, namespace: scope}
	if err := c.verify(rw); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *checkpointViews) attach(nodeRoot, filestore string) error {
	for _, p := range []string{nodeRoot, filestore} {
		var dev uint64
		fd, err := openCheckpointDir(p, &dev)
		if err != nil {
			return err
		}
		unix.Close(fd)
		if dev == c.roots.roDev || dev == c.roots.rwDev {
			return fmt.Errorf("runtime workspace must be private: %s", p)
		}
	}
	c.local = filepath.Join(nodeRoot, ".checkpoint-inputs")
	return os.MkdirAll(c.local, 0700)
}

func artifactPath(root, slot string) string { return filepath.Join(root, "artifacts", slot) }

func validArtifact(root, path string) bool {
	slot := filepath.Base(path)
	return validKey(slot) && path == artifactPath(root, slot)
}

// RestoreSource maps the public path before even the server's auxiliary
// metadata validation. Only reserved immutable names are valid.
func (r *Handler) RestoreSource(path string) (string, error) {
	client, ok := r.runsc.(*Client)
	if !ok || client.Options.views == nil {
		return path, nil
	}
	roots := client.Options.views.roots
	read, err := mapRoot(path, roots.rw, roots.ro)
	if err != nil {
		return "", err
	}
	if !validArtifact(roots.ro, read) {
		return "", errors.New("invalid retained restore path")
	}
	fd, err := openCheckpointSubdir(roots.ro, &roots.roDev, read)
	if err != nil {
		return "", err
	}
	return read, unix.Close(fd)
}

// ValidateCheckpointOutput runs before the server creates a public directory.
func (r *Handler) ValidateCheckpointOutput(path string) error {
	client, ok := r.runsc.(*Client)
	if !ok || client.Options.views == nil {
		return nil
	}
	c := client.Options.views
	roots := c.roots
	if !validArtifact(roots.rw, path) {
		return errors.New("invalid retained checkpoint output")
	}
	fd, err := openCheckpointSubdir(roots.rw, &roots.rwDev, path)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return c.verify(roots.rw)
}

// ValidateCaptureOwner rejects clients that do not protect an unresolved
// capture before making this RPC. This header negotiates semantics only.
// Authentication and access to the daemon socket remain deployment concerns.
func (r *Handler) ValidateCaptureOwner(ctx context.Context, id, path string, retry bool) (bool, error) {
	client, ok := r.runsc.(*Client)
	if !ok || client.Options.views == nil {
		return false, nil
	}
	versions := metadata.ValueFromIncomingContext(ctx, "x-checkpoint-retention")
	if len(versions) != 1 || versions[0] != "execution-v2" {
		return false, errors.New("dual views require execution input retention")
	}
	if err := r.ValidateCheckpointOutput(path); err != nil {
		return false, err
	}
	in, err := client.Options.views.load(id)
	if err != nil {
		return false, err
	}
	if retry != (in.Stop != "") || (retry && in.Stop != filepath.Base(path)) {
		return false, errors.New("retry the original reserved checkpoint")
	}
	for _, ref := range []*imageRef{in.Origin, in.Head} {
		if ref != nil && ref.Slot == filepath.Base(path) {
			return false, errors.New("checkpoint overlaps active input")
		}
	}
	return true, nil
}

// CompleteStoppedCheckpoint runs under the same per-instance lock as
// ValidateCaptureOwner. The execution owner still holds the artifact.
func (r *Handler) CompleteStoppedCheckpoint(id, path string) error {
	client, ok := r.runsc.(*Client)
	if !ok || client.Options.views == nil {
		return errors.New("missing retained checkpoint views")
	}
	c := client.Options.views
	in, err := c.load(id)
	if err != nil {
		return err
	}
	if in.Stop == "" || path != artifactPath(c.roots.rw, in.Stop) {
		return errors.New("stopping checkpoint reservation changed")
	}
	return c.release(id)
}
