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
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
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
		// Parent reads and links use RW. Lazy adoption uses the RO view.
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
	if pending, err := pendingCapture(dir); pending || err != nil {
		return err
	}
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

func (c *Client) removeLockedGeneration(id string) error {
	if !filepath.IsAbs(c.Options.FilestoreDir) {
		return nil
	}
	return c.removeLockedGenerationDir(c.generationState(id))
}

func (c *Client) removeLockedGenerationDir(dir string) error {
	if pending, err := pendingCapture(dir); err != nil {
		return err
	} else if pending {
		return errors.New("CHECKPOINT_PUBLISH_PENDING")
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

//go:embed filestore_publish.py
var filestorePublisher string

type capture struct {
	ID, Frozen, Images, Generation string
	Parent, ParentPath             string
	MainBytes                      int64
	Aux                            []string
}

func pendingCapture(state string) (bool, error) {
	_, err := os.Lstat(filepath.Join(state, "pending.json"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (r *Handler) CheckpointState(id string) (bool, bool, error) {
	c, ok := r.runsc.(*Client)
	if !ok {
		return false, false, nil
	}
	active, err := c.hasGenerationState(id)
	if !active && err == nil && c.Options.AutomaticCheckpoints {
		if store := c.Options.catalog; store != nil {
			if stop, err := store.stopping(id); stop || err != nil {
				return false, stop, err
			}
		}
		// The runtime owns replay. A stopping intent must survive runtime
		// exit and block deletion until the caller retries the checkpoint.
		state, err := c.loadState(id)
		if errors.Is(err, os.ErrNotExist) {
			return false, false, nil
		}
		if err != nil {
			return false, false, err
		}
		if dir := state.Sandbox.CheckpointRecovery; dir != "" {
			_, err := os.Lstat(filepath.Join(dir, "intent"))
			if errors.Is(err, os.ErrNotExist) {
				return false, false, nil
			}
			return false, err == nil, err
		}
	}
	if !active || err != nil {
		return false, false, err
	}
	pending, err := pendingCapture(c.generationState(id))
	return true, pending, err
}

var (
	fsyncDirFn        = fsyncDir
	beforeCaptureHook func()
)

func storeJSON(dir, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := util.AtomicWriteFile(filepath.Join(dir, name), data, 0600); err != nil {
		return err
	}
	return fsyncDirFn(dir)
}

// runCapture splits cmd.Start and cmd.Wait so the caller knows whether a child
// process was ever launched. started is true iff cmd.Start returned nil.
func runCapture(ctx context.Context, lock *os.File, bin string, args ...string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("runsc checkpoint: %w", err)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.ExtraFiles = []*os.File{lock}
	cmd.WaitDelay = time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return false, fmt.Errorf("runsc checkpoint: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		return true, fmt.Errorf("runsc checkpoint: %w: %s", err, out.Bytes())
	}
	return true, nil
}

func (p *capture) copyAux(src, dst string, backup bool) error {
	names := p.Aux
	if backup {
		names = []string{"extra_images.json", runtimecore.ManagedHostsStateFile, runtimecore.RootfsSeedName}
	}
	for _, name := range names {
		if filepath.Base(name) != name {
			return errors.New("invalid pending auxiliary filename")
		}
		data, err := os.ReadFile(filepath.Join(src, name))
		if backup && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if backup {
			p.Aux = append(p.Aux, name)
		}
		if err != nil {
			return err
		}
		if err := util.AtomicWriteFile(filepath.Join(dst, name), data, 0600); err != nil {
			return err
		}
	}
	return fsyncDir(dst)
}

func (c *Client) stoppingParent(state string, p *capture, pages *os.File) error {
	pin, err := os.ReadFile(filepath.Join(state, "pin"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if p.ParentPath == filepath.Join(string(pin), checkpointPagesName) {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(pages.Fd()), &st); err != nil {
		return err
	}
	const name = "stopping-parent-pages.img"
	// A crash between linking the parent and persisting intent leaves an
	// unused link. Only another stopping capture without intent may replace it.
	if err := os.Remove(filepath.Join(string(pin), name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := c.Options.checkpointRoots.linkPin(p.ParentPath, string(pin), name, st); err != nil {
		return err
	}
	p.ParentPath = filepath.Join(string(pin), name)
	return nil
}

func (r *Handler) PublishCheckpoint(ctx context.Context, cfg runtimecore.CheckpointConfig, retry bool, syncOutput func(context.Context, string) error) error {
	c := r.runsc.(*Client)
	state := c.generationState(cfg.ID)
	lock, err := lockGeneration(state)
	if err != nil {
		return err
	}
	defer lock.Close()
	if pending, err := pendingCapture(state); err != nil {
		return err
	} else if pending != retry {
		return errors.New("checkpoint pending state changed")
	}
	if err := sweepGeneration(state); err != nil {
		return err
	}
	defer func() {
		if err := sweepGeneration(state); err != nil {
			logrus.WithError(err).Warn("sweep checkpoint cache")
		}
	}()
	dst := cfg.Directory
	if !filepath.IsAbs(dst) {
		return errors.New("absolute checkpoint path required")
	}
	if err := util.ValidateRestoreDirectorySeparation(dst, filepath.Dir(state)); err != nil {
		return err
	}
	if err := c.Options.checkpointRoots.checkCloneMount(dst); err != nil {
		return err
	}
	bundle, err := util.JoinWithinRoot(r.sandboxRoot, cfg.ID)
	if err != nil {
		return err
	}
	if err := util.ValidateRestoreDirectorySeparation(dst, bundle); err != nil {
		return err
	}
	aux := filepath.Join(state, "pending-aux")
	pending := filepath.Join(state, "pending.json")
	p := capture{ID: cfg.ID}
	var parent, origin *os.File
	data, err := os.ReadFile(filepath.Join(state, "origin"))
	if err == nil {
		origin, err = os.OpenFile(filepath.Join(string(data), "filestore-0"), os.O_RDONLY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer origin.Close()
	} else if !os.IsNotExist(err) {
		return err
	}
	args := c.globalArgs()
	tracking := false
	if !retry {
		flag, err := os.ReadFile(filepath.Join(state, "tracking"))
		if err != nil {
			return err
		}
		tracking, err = strconv.ParseBool(string(flag))
		if err != nil {
			return err
		}
		if tracking {
			args = append(args, "--memory-dirty-tracking=write-protect")
		}
	}
	args = append(args, "checkpoint", "--skip-filestore-pages")
	if origin != nil {
		args = append(args, "--filestore-extent-snapshot")
	}
	run := true
	rollbackUnstartedPending := func() error {
		var rollbackErr error
		if err := os.Remove(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackErr = errors.Join(rollbackErr, err)
		}
		if err := fsyncDir(state); err != nil {
			rollbackErr = errors.Join(rollbackErr, err)
		}
		if err := os.RemoveAll(aux); err != nil {
			rollbackErr = errors.Join(rollbackErr, err)
		}
		if filepath.Base(p.ParentPath) == "stopping-parent-pages.img" {
			if err := os.Remove(p.ParentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				rollbackErr = errors.Join(rollbackErr, err)
			}
		}
		return rollbackErr
	}
	if retry {
		raw, err := os.ReadFile(pending)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		if cfg.LeaveRunning || p.ID != cfg.ID || filepath.Base(p.Frozen) != p.Frozen || !strings.HasPrefix(p.Frozen, "frozen-") || filepath.Base(p.Images) != p.Images || !strings.HasPrefix(p.Images, "images-") {
			return errors.New("pending checkpoint mismatch")
		}
		if err := r.waitStopped(ctx, p.ID); err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(state, p.Images, "checkpoint.resume-publish.tmp")); err == nil {
			args = append(args, "--resume-publish")
		} else if os.IsNotExist(err) {
			if _, err := os.Stat(filepath.Join(state, p.Frozen, filestoreManifestName)); err != nil {
				return fmt.Errorf("no completed or resumable capture: %w", err)
			}
			run = false
		} else {
			return err
		}
		if p.Parent != "" {
			parent, err = os.OpenFile(p.ParentPath, os.O_RDONLY|unix.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			defer parent.Close()
		}
		if _, err := os.Stat(aux); err != nil {
			return err
		}
	} else {
		if spec, specErr := runtimecore.LoadSpec(filepath.Join(bundle, config.SandboxSpecFile)); specErr == nil && spec.Root != nil && spec.Root.Readonly {
			return errors.New("incremental checkpoint requires a writable root filestore")
		}
		frozen, err := os.MkdirTemp(state, "frozen-")
		if err != nil {
			return err
		}
		image, err := os.MkdirTemp(state, "images-")
		if err != nil {
			return err
		}
		p.Frozen, p.Images = filepath.Base(frozen), filepath.Base(image)
		if cfg.LeaveRunning {
			args = append(args, "--leave-running")
		}
		if cfg.Compress {
			args = append(args, "--compression=flate-best-speed")
		} else {
			args = append(args, "--compression=none")
			if c.Options.CheckpointDirectIO {
				args = append(args, "--direct")
			}
			if tracking {
				p.Generation = uuid.NewString()
				args = append(args, "--memory-generation="+p.Generation)
				dir, err := memoryParentDir(state)
				if err != nil {
					return err
				}
				if dir != "" {
					var receipt completeMemoryReceipt
					receipt, parent, err = openCompleteMemoryParent(dir)
					if err != nil {
						return err
					}
					if parent != nil {
						defer parent.Close()
						p.Parent, p.MainBytes, p.ParentPath = receipt.Generation, receipt.Memory.MainBytes, filepath.Join(dir, checkpointPagesName)
						args = append(args, "--memory-parent="+p.Parent)
					}
				}
			}
		}
		if err := writeCheckpointHosts(bundle, dst); err != nil {
			return err
		}
		if !cfg.LeaveRunning {
			if err := os.RemoveAll(aux); err != nil {
				return err
			}
			if err := os.Mkdir(aux, 0700); err != nil {
				return err
			}
			if err := p.copyAux(dst, aux, true); err != nil {
				return err
			}
			if parent != nil {
				if err := c.stoppingParent(state, &p, parent); err != nil {
					return err
				}
			}
			if err := storeJSON(state, "pending.json", p); err != nil {
				return errors.Join(err, rollbackUnstartedPending())
			}
		}
	}
	frozen, image := filepath.Join(state, p.Frozen), filepath.Join(state, p.Images)
	if run {
		if beforeCaptureHook != nil {
			beforeCaptureHook()
		}
		args = append(args, "--filestore-snapshot-dir="+frozen, "--image-path", image, cfg.ID)
		started, err := runCapture(ctx, lock, c.Binary, args...)
		if err != nil {
			if !retry && !cfg.LeaveRunning && !started {
				return errors.Join(err, rollbackUnstartedPending())
			}
			return err
		}
	}
	if err := p.compose(ctx, state, frozen, image, dst, lock, parent, origin); err != nil {
		return err
	}
	if !cfg.LeaveRunning {
		if err := p.copyAux(aux, dst, false); err != nil {
			return err
		}
	}
	if err := syncOutput(ctx, dst); err != nil {
		return fmt.Errorf("CHECKPOINT_OUTPUT_SYNC_INCOMPLETE: %w", err)
	}
	receipt, err := os.ReadFile(filepath.Join(dst, "incremental.json"))
	if err != nil {
		return err
	}
	var head struct{ Generation string }
	if err := json.Unmarshal(receipt, &head); err != nil {
		return err
	}
	if head.Generation == "" || p.Generation != "" && head.Generation != p.Generation {
		return errors.New("invalid publication generation")
	}
	if err := storeJSON(state, "latest.json", map[string]string{"generation": head.Generation, "frozen": p.Frozen, "remote": dst}); err != nil {
		return err
	}
	if !cfg.LeaveRunning {
		if err := os.Remove(pending); err != nil {
			return err
		}
		if err := fsyncDir(state); err != nil {
			logrus.WithError(err).Warn("checkpoint committed but intent removal not durable")
			return nil
		}
		if err := os.RemoveAll(aux); err != nil {
			logrus.WithError(err).Warn("remove checkpoint backup")
		}
		if filepath.Base(p.ParentPath) == "stopping-parent-pages.img" {
			if err := os.Remove(p.ParentPath); err != nil {
				logrus.WithError(err).Warn("remove stopping memory parent")
			}
		}
	}
	return nil
}

func writeCheckpointHosts(bundle, dst string) error {
	state, seed, err := managedHostsCheckpointMaterial(bundle)
	if err != nil || state == nil {
		return err
	}
	if privateManagedHosts(state) {
		if err := writeHostsSeed(dst, seed); err != nil {
			return err
		}
	}
	return runtimecore.WriteManagedHostsState(dst, state)
}

func (p capture) compose(ctx context.Context, state, frozen, image, dst string, lock, parent, origin *os.File) error {
	args := []string{"-I", "-c", filestorePublisher, state, frozen, image, dst, "--flock-fd", "3"}
	files := []*os.File{lock}
	if p.Generation != "" {
		args = append(args, "--memory-generation", p.Generation)
	}
	if parent != nil {
		args = append(args, "--memory-parent", p.Parent, strconv.FormatInt(p.MainBytes, 10), strconv.Itoa(3+len(files)))
		files = append(files, parent)
	}
	if origin != nil {
		args = append(args, "--origin-fd", strconv.Itoa(3+len(files)))
		files = append(files, origin)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", args...)
	cmd.WaitDelay = time.Second
	cmd.ExtraFiles = files
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("publish checkpoint: %w: %s", err, out)
	}
	var fields logrus.Fields
	if err := json.Unmarshal(out, &fields); err != nil {
		return err
	}
	fields["sandbox_id"] = p.ID
	logrus.WithFields(fields).Info("composed incremental checkpoint")
	return nil
}

func probeReflink(dir string) error {
	src, err := os.CreateTemp(dir, ".clone-probe-*")
	if err != nil {
		return err
	}
	defer os.Remove(src.Name())
	defer src.Close()
	dst, err := os.CreateTemp(dir, ".clone-probe-*")
	if err != nil {
		return err
	}
	defer os.Remove(dst.Name())
	defer dst.Close()
	if _, err := src.Write([]byte{1}); err != nil {
		return err
	}
	return unix.IoctlFileClone(int(dst.Fd()), int(src.Fd()))
}

// The CLI can exit before the dying sentry has disappeared from inventory.
func (r *Handler) waitStopped(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		states, err := r.List(ctx)
		if err != nil {
			return err
		}
		for _, s := range states {
			if s != nil && s.ID == id && s.Status == runtimecore.SandboxStatusExited && s.InitProcessPid <= 0 {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("cannot confirm stopped source: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func checkRunscIncrementalFlags(ctx context.Context, bin string, incremental, tracking, demand, unit bool) error {
	return probeRunscFlags(ctx, bin, incremental, tracking, demand, unit, false, false)
}

func probeRunscFlags(ctx context.Context, bin string, incremental, tracking, demand, unit, automatic, retained bool) error {
	if !incremental && !tracking && !demand && !unit && !automatic {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	flags := make(map[string]bool)
	// Top-level help lists only common flags. The checkpoint command
	// prints its own options and exits with status 128.
	for _, args := range [][]string{{"--help"}, {"flags"}, {"checkpoint", "--help"}} {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.WaitDelay = time.Second
		out, err := cmd.CombinedOutput()
		if err != nil && !(len(args) == 2 && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 128) {
			return fmt.Errorf("probe runsc %v: %w", args, err)
		}
		for line := range strings.Lines(string(out)) {
			fields := strings.Fields(line)
			if len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
				flags[fields[0]] = true
			}
		}
	}
	for _, check := range []struct {
		enabled bool
		name    string
	}{
		{incremental, "filestore-lazy-restore"}, {incremental, "filestore-extent-snapshot"}, {incremental, "resume-publish"},
		{incremental, "skip-filestore-pages"}, {incremental, "filestore-snapshot-dir"}, {incremental, "filestore-adopt-dir"},
		{tracking, "memory-dirty-tracking"}, {tracking, "memory-generation"}, {tracking, "memory-parent"},
		{automatic, "checkpoint-mode"}, {retained, "copy-sources"}, {demand, "restore-page-prefetch"}, {unit, "restore-map-unit"},
	} {
		if check.enabled && !flags["-"+check.name] && !flags["--"+check.name] {
			return fmt.Errorf("runsc %s lacks required --%s", bin, check.name)
		}
	}
	return nil
}
