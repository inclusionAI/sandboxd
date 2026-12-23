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

package runsc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

func (c *Client) generationState(id string) string {
	// Hash the whole identifier to keep the cache within the operator-owned XFS.
	return filepath.Join(c.Options.FilestoreDir, ".generations", fmt.Sprintf("%x", sha256.Sum256([]byte(id))))
}

func (c *Client) createGenerationState(id, origin string) (retErr error) {
	if !filepath.IsAbs(c.Options.FilestoreDir) {
		return fmt.Errorf("incremental filestore directory must be absolute")
	}
	if origin != "" {
		if !filepath.IsAbs(origin) {
			return fmt.Errorf("incremental restore requires an absolute shared origin")
		}
		data, err := os.ReadFile(filepath.Join(origin, filestoreManifestName))
		if err != nil {
			return err
		}
		var manifest struct{ Filestores []struct{ File string } }
		if err := json.Unmarshal(data, &manifest); err != nil {
			return err
		}
		if len(manifest.Filestores) != 1 || manifest.Filestores[0].File != "filestore-0" {
			return fmt.Errorf("incremental restore requires a single root filestore")
		}
		// Both the embedded publisher and memoryParentDir consume this marker.
		// Persist the RW name once, leaving runsc's lazy adoption on RO.
		origin, err = mapRoot(origin, c.Options.checkpointRoots.ro, c.Options.checkpointRoots.rw)
		if err != nil {
			return err
		}
	}
	dir := c.generationState(id)
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, c.removeGenerationState(id))
		}
	}()
	if err := fsyncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := util.AtomicWriteFile(filepath.Join(dir, "sandbox-id"), []byte(id), 0600); err != nil {
		return err
	}
	if err := util.AtomicWriteFile(filepath.Join(dir, "tracking"), []byte(strconv.FormatBool(c.Options.MemoryDirtyTracking)), 0600); err != nil {
		return err
	}
	roots := c.Options.checkpointRoots
	if roots.rw != "" {
		node, err := os.Hostname()
		if err != nil {
			return err
		}
		pin := filepath.Join(roots.rw, ".sandboxd-pins", node, uuid.NewString())
		if err := util.AtomicWriteFile(filepath.Join(dir, "pin"), []byte(pin), 0600); err != nil {
			return err
		}
		if err := fsyncDir(dir); err != nil {
			return err
		}
		if err := roots.makePin(pin); err != nil {
			return err
		}
		if origin != "" {
			if err := roots.pinOrigin(filepath.Dir(origin), pin); err != nil {
				return err
			}
			origin = pin
		}
	}
	if origin != "" {
		if err := util.AtomicWriteFile(filepath.Join(dir, "origin"), []byte(origin), 0600); err != nil {
			return err
		}
	}
	return fsyncDir(dir)
}

func fsyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Use the cache directory inode as the lock. The publisher inherits the same
// open file description, so even a daemon crash cannot expose a live publisher
// to recovery. Closing (without LOCK_UN) releases the last holder's lock.
func lockGeneration(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		var opened, current os.FileInfo
		opened, err = f.Stat()
		if err == nil {
			current, err = os.Lstat(dir)
		}
		if err == nil && (!opened.IsDir() || !os.SameFile(opened, current)) {
			err = fmt.Errorf("generation directory replaced: %s", dir)
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// The local head is the commit record. Never consult or delete shared output
// here: its lifetime and external visibility are controlled by the caller.
func sweepGeneration(dir string) error {
	// A previous publisher may have renamed the head and then failed directory
	// fsync. Never remove either frozen parent until the observed head is durable.
	if err := fsyncDir(dir); err != nil {
		return err
	}
	var head struct{ Frozen, Generation, Remote string }
	p := filepath.Join(dir, "latest.json")
	data, err := os.ReadFile(p)
	if err == nil {
		if err := json.Unmarshal(data, &head); err != nil {
			return err
		}
		if filepath.Base(head.Frozen) != head.Frozen || !strings.HasPrefix(head.Frozen, "frozen-") || len(head.Frozen) == len("frozen-") || head.Generation == "" || !filepath.IsAbs(head.Remote) {
			return fmt.Errorf("invalid generation head in %s", dir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("unreadable generation head in %s", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if name == head.Frozen {
			continue
		}
		if (e.IsDir() && (strings.HasPrefix(name, "frozen-") || strings.HasPrefix(name, "images-"))) || (name == "latest.tmp" && e.Type().IsRegular()) {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

func recoverGenerationCaches(filestore string) error {
	if !filepath.IsAbs(filestore) {
		return nil
	}
	root := filepath.Join(filestore, ".generations")
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(e.Name()); err != nil {
			continue
		}
		dir := filepath.Join(root, e.Name())
		f, err := lockGeneration(dir)
		if err == nil {
			err = sweepGeneration(dir)
			f.Close()
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			logrus.WithError(err).Warnf("defer incremental cache recovery for %s", dir)
		}
	}
	return nil
}

func (c *Client) removeGenerationState(id string) error {
	if !filepath.IsAbs(c.Options.FilestoreDir) {
		return nil
	}
	dir := c.generationState(id)
	f, err := lockGeneration(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return c.removeLockedGenerationDir(dir)
}

func (c *Client) removeLockedGenerationDir(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, "pending.json")); err == nil {
		return errors.New("CHECKPOINT_PUBLISH_PENDING")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pin, err := os.ReadFile(filepath.Join(dir, "pin"))
	if err == nil {
		roots := c.Options.checkpointRoots
		base := filepath.Join(roots.rw, ".sandboxd-pins")
		path := string(pin)
		if roots.rw == "" || filepath.Dir(filepath.Dir(path)) != base || filepath.Clean(path) != path || uuid.Validate(filepath.Base(path)) != nil {
			return errors.New("invalid or unavailable generation pin")
		}
		parent, err := openCheckpointSubdir(roots.rw, &roots.rwDev, filepath.Dir(path))
		if err == nil {
			defer unix.Close(parent)
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		} else if err := roots.probe(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.RemoveAll(dir)
}

func (r *Handler) ReconcileOrphanGenerations(ctx context.Context, activeIDs map[string]bool) error {
	c, ok := r.runsc.(*Client)
	if !ok {
		return nil
	}
	return c.reconcileOrphanGenerations(ctx, activeIDs)
}

func (c *Client) reconcileOrphanGenerations(ctx context.Context, activeIDs map[string]bool) error {
	if !filepath.IsAbs(c.Options.FilestoreDir) {
		return nil
	}
	root := filepath.Join(c.Options.FilestoreDir, ".generations")
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	activeHashes := make(map[string]bool, len(activeIDs))
	for id := range activeIDs {
		activeHashes[fmt.Sprintf("%x", sha256.Sum256([]byte(id)))] = true
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !e.IsDir() || len(e.Name()) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(e.Name()); err != nil {
			continue
		}
		if activeHashes[e.Name()] {
			continue
		}
		dir := filepath.Join(root, e.Name())
		f, err := lockGeneration(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("lock orphan generation %s: %w", dir, err)
		}
		err = func() error {
			defer f.Close()
			if _, statErr := os.Lstat(filepath.Join(dir, "pending.json")); statErr == nil {
				return nil
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return statErr
			}
			if idBytes, readErr := os.ReadFile(filepath.Join(dir, "sandbox-id")); readErr == nil {
				id := string(idBytes)
				if fmt.Sprintf("%x", sha256.Sum256([]byte(id))) != e.Name() {
					return fmt.Errorf("corrupt generation sandbox-id in %s", dir)
				}
				if activeIDs[id] {
					return nil
				}
			} else if !errors.Is(readErr, os.ErrNotExist) {
				return readErr
			}
			return c.removeLockedGenerationDir(dir)
		}()
		if err != nil {
			return fmt.Errorf("clean orphan generation %s: %w", dir, err)
		}
		logrus.Infof("retired orphan incremental generation %s during startup recovery", dir)
	}
	return nil
}

func (c *Client) hasGenerationState(id string) (bool, error) {
	if !filepath.IsAbs(c.Options.FilestoreDir) {
		return false, nil
	}
	_, err := os.Stat(c.generationState(id))
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}
