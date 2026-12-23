// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func retainedMounts(rw, ro, control string, extra []string) (*catalog, error) {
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
			if err := verifyCheckpointReadOnly(fd, imageStore+"/namespace"); err != nil {
				return nil, err
			}
		}
	}
	if r.rwDev == r.roDev {
		return nil, errors.New("independent checkpoint clients required")
	}
	c, err := openCatalog(r, control)
	if err != nil {
		return nil, err
	}
	c.namespace, err = readKey(filepath.Join(control, "namespace"))
	if err != nil {
		return nil, err
	}
	if err := c.verify(ro, &r.roDev); err != nil {
		return nil, err
	}
	if err := c.verify(rw, &r.rwDev); err != nil {
		return nil, err
	}
	if _, err := os.ReadDir(c.owners()); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *catalog) attach(nodeRoot, filestore string) error {
	for _, p := range []string{nodeRoot, filestore} {
		var dev uint64
		fd, err := openCheckpointDir(p, &dev)
		if err != nil {
			return err
		}
		unix.Close(fd)
		if dev == c.roots.roDev || dev == c.roots.rwDev || underRoot(p, c.control) || underRoot(c.control, p) {
			return fmt.Errorf("runtime workspace must be private: %s", p)
		}
	}
	lock, err := c.fence(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	c.node, err = ensureKey(filepath.Join(nodeRoot, ".reference-node"))
	if err != nil {
		return err
	}
	return c.recoverDeletes(nodeRoot)
}

// RestoreSource maps the public path before even the server's auxiliary
// metadata validation. Private generation and control paths are never inputs.
func (r *Handler) RestoreSource(path string) (string, error) {
	client, ok := r.runsc.(*Client)
	if !ok || client.Options.catalog == nil {
		return path, nil
	}
	roots := client.Options.catalog.roots
	read, err := mapRoot(path, roots.rw, roots.ro)
	if err != nil {
		return "", err
	}
	if read == roots.ro || underRoot(read, filepath.Join(roots.ro, imageStore)) {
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
	if !ok || client.Options.catalog == nil {
		return nil
	}
	c := client.Options.catalog
	roots := c.roots
	if path == roots.rw || !underRoot(path, roots.rw) || filepath.Clean(path) != path || underRoot(path, c.store()) || underRoot(path, filepath.Join(roots.rw, ".sandboxd-pins")) {
		return errors.New("invalid retained checkpoint output")
	}
	fd, err := openCheckpointSubdir(roots.rw, &roots.rwDev, filepath.Dir(path))
	if err != nil {
		return err
	}
	unix.Close(fd)
	if err := roots.checkCloneMount(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return c.verify(roots.rw, &roots.rwDev)
}

// Mark the release before runsc teardown. A failed delete is retryable but
// must not permit the sandbox ID to acquire a different live generation.
func (c *catalog) beginDelete(id string) error {
	return c.transact(id, func(o *owner) error {
		if o.Stop != "" {
			return errors.New("CHECKPOINT_PUBLISH_PENDING")
		}
		o.Deleting = true
		return nil
	})
}

// recoverDeletes is called only at startup, under the exclusive catalog
// fence. Never infer a dead reader from time or from a different node.
func (c *catalog) recoverDeletes(root string) error {
	entries, err := os.ReadDir(c.owners())
	if err != nil {
		return err
	}
	client := Client{RootDir: root}
	for _, de := range entries {
		if !strings.HasPrefix(de.Name(), c.node+"-") {
			continue
		}
		path := filepath.Join(c.owners(), de.Name())
		var o owner
		if err := readRecord(path, &o); err != nil {
			return err
		}
		if err := o.validate(); err != nil {
			return err
		}
		if c.ownerPath(o.ID) != path || filepath.Base(o.ID) != o.ID {
			return errors.New("invalid recovered owner")
		}
		if !o.Deleting || o.Stop != "" {
			continue
		}
		if _, err := os.Lstat(client.stateFilePath(o.ID)); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return fsyncDir(c.owners())
}
