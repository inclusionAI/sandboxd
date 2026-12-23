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
	"strings"

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/internal/util"
	"golang.org/x/sync/singleflight"
	"golang.org/x/sys/unix"
)

// The operator provisions a linearizable POSIX control volume, separate
// from the data clients. Only publishers and explicit GC mutate shared data.
// Each sandbox has a durable owner record. Readers and publishers share the
// catalog fence. A sweep takes it exclusively and never expires live leases.
const imageStore = ".sandboxd-generations"
const refFile = "reference.json"

type catalog struct {
	roots                    checkpointRoots
	control, namespace, node string
	controlDev               uint64
	// Only concurrent checks of the same namespace may share a read.
	// Keep no cached verdict across operations or GC fences.
	namespaceChecks *singleflight.Group
}

type fileID struct {
	Dev, Ino uint64
	Size     int64
}

func identityOf(f *os.File) (fileID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return fileID{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino == 0 {
		return fileID{}, errors.New("expected a regular checkpoint file")
	}
	return fileID{uint64(st.Dev), st.Ino, st.Size}, nil
}

// A view records identities in the mount on which a reader was opened.
// A different mount may report a different device for the same resource.
type imageRef struct {
	Slot, Generation, Digest string
	Pages                    fileID
	Root                     *fileID
}

type owner struct {
	ID           string
	Origin, Head *imageRef
	// A writer can lose the CLI response after the Sentry promoted its head.
	// Keep every uncertain generation until a later successful commit or delete.
	Writing  []string
	Stop     string
	Deleting bool
}

func validKey(s string) bool {
	u, err := uuid.Parse(s)
	return err == nil && u.String() == s && u != uuid.Nil
}

func writeRecord(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := util.AtomicWriteFile(path, b, 0600); err != nil {
		return err
	}
	return fsyncDir(filepath.Dir(path))
}

func readRecord(path string, v any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := identityOf(f)
	if err != nil {
		return err
	}
	if st.Size > 1<<20 {
		return errors.New("oversize checkpoint reference")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return err
	}
	if int64(len(b)) != st.Size {
		return errors.New("unstable checkpoint reference")
	}
	return json.Unmarshal(b, v)
}

func readKey(path string) (string, error) {
	var key string
	if err := readRecord(path, &key); err != nil {
		return "", err
	}
	if !validKey(key) {
		return "", errors.New("invalid checkpoint namespace key")
	}
	return key, nil
}

func ensureKey(path string) (string, error) {
	key, err := readKey(path)
	if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	key = uuid.NewString()
	if err := writeRecord(path, key); err != nil {
		return "", err
	}
	return key, nil
}

func openCatalog(r checkpointRoots, control string) (*catalog, error) {
	if !filepath.IsAbs(control) || filepath.Clean(control) != control || control == "/" || r.rw == "" {
		return nil, errors.New("checkpoint reference root must be an absolute private control directory")
	}
	c := &catalog{roots: r, control: control, namespaceChecks: new(singleflight.Group)}
	fd, err := openCheckpointDir(control, &c.controlDev)
	if err != nil {
		return nil, err
	}
	unix.Close(fd)
	for _, p := range []string{r.rw, r.ro} {
		if p != "" && (underRoot(p, control) || underRoot(control, p)) {
			return nil, errors.New("overlapping checkpoint catalog and data roots")
		}
	}
	if c.controlDev == r.rwDev || c.controlDev == r.roDev {
		return nil, errors.New("reference directory must be on a separate control filesystem")
	}
	return c, nil
}

func (c *catalog) fence(exclusive bool) (*os.File, error) {
	dev := c.controlDev
	fd, err := openCheckpointDir(c.control, &dev)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	raw, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(raw), c.control)
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
	}
	if err := unix.Flock(raw, mode); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

func (c *catalog) store() string            { return filepath.Join(c.roots.rw, imageStore) }
func (c *catalog) hidden(key string) string { return filepath.Join(c.store(), key) }
func (c *catalog) owners() string           { return filepath.Join(c.control, "owners") }

// initialize is an explicit administrative operation. Never create a new
// catalog when a node merely starts or a configured mount disappears.
func (c *catalog) initialize() error {
	lock, err := c.fence(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := os.Mkdir(c.store(), 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fd, err := openCheckpointSubdir(c.roots.rw, &c.roots.rwDev, c.store())
	if err != nil {
		return err
	}
	unix.Close(fd)
	data := filepath.Join(c.store(), "namespace")
	key, err := readKey(data)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if key != "" {
		actual, err := readKey(filepath.Join(c.control, "namespace"))
		if err != nil || actual != key {
			return errors.New("existing data volume belongs to a different catalog")
		}
		_, err = os.ReadDir(c.owners())
		return err
	}
	files, err := os.ReadDir(c.store())
	if err != nil {
		return err
	}
	if len(files) != 0 {
		return errors.New("refusing to initialize non-empty generation store")
	}
	if err := os.Mkdir(c.owners(), 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	owners, err := os.ReadDir(c.owners())
	if err != nil {
		return err
	}
	if len(owners) != 0 {
		return errors.New("refusing to initialize catalog with live owners")
	}
	key, err = ensureKey(filepath.Join(c.control, "namespace"))
	if err != nil {
		return err
	}
	if err := writeRecord(data, key); err != nil {
		return err
	}
	return fsyncDir(c.roots.rw)
}

func (c *catalog) verify(dataRoot string, dev *uint64) error {
	expected := *dev
	_, err, _ := c.namespaceChecks.Do(fmt.Sprintf("%d:%s", expected, dataRoot), func() (any, error) {
		return nil, c.verifyNamespace(dataRoot, expected)
	})
	return err
}

func (c *catalog) verifyNamespace(dataRoot string, expected uint64) error {
	key, err := readKey(filepath.Join(c.control, "namespace"))
	if err != nil {
		return err
	}
	if c.namespace != "" && key != c.namespace {
		return errors.New("checkpoint catalog replaced")
	}
	path := filepath.Join(dataRoot, imageStore)
	fd, err := openCheckpointSubdir(dataRoot, &expected, path)
	if err != nil {
		return err
	}
	unix.Close(fd)
	actual, err := readKey(filepath.Join(path, "namespace"))
	if err != nil {
		return err
	}
	if actual != key {
		return errors.New("checkpoint namespace mismatch")
	}
	return nil
}

func (c *catalog) ownerPath(id string) string {
	return filepath.Join(c.owners(), fmt.Sprintf("%s-%x.json", c.node, sha256.Sum256([]byte(id))))
}

func (o *owner) validate() error {
	if o.ID == "" {
		return errors.New("empty checkpoint owner")
	}
	for _, ref := range []*imageRef{o.Origin, o.Head} {
		if ref != nil && (!validKey(ref.Slot) || ref.Generation == "" || ref.Digest == "" || ref.Pages.Ino == 0) {
			return errors.New("invalid checkpoint reference")
		}
	}
	for _, slot := range o.Writing {
		if !validKey(slot) {
			return errors.New("invalid pending reference")
		}
	}
	if o.Stop != "" && (len(o.Writing) == 0 || o.Writing[len(o.Writing)-1] != o.Stop) {
		return errors.New("invalid stopping reference")
	}
	return nil
}

// Serialize changes to a single record independently of the GC fence.
// Bound the number of persistent lock files even under high churn.
func (c *catalog) transact(id string, fn func(*owner) error) error {
	if !validKey(c.node) || id == "" {
		return errors.New("missing checkpoint owner identity")
	}
	lock, err := c.fence(false)
	if err != nil {
		return err
	}
	defer lock.Close()
	key, err := readKey(filepath.Join(c.control, "namespace"))
	if err != nil {
		return err
	}
	if key != c.namespace {
		return errors.New("checkpoint catalog replaced")
	}
	bucket := sha256.Sum256([]byte(id))
	shard, err := os.OpenFile(filepath.Join(c.control, fmt.Sprintf(".shard-%02x", bucket[0])), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer shard.Close()
	if err := unix.Flock(int(shard.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	path := c.ownerPath(id)
	var o owner
	if err := readRecord(path, &o); errors.Is(err, os.ErrNotExist) {
		o.ID = id
	} else if err != nil {
		return err
	}
	if err := o.validate(); err != nil {
		return err
	}
	if o.ID != id {
		return errors.New("checkpoint owner mismatch")
	}
	if err := fn(&o); err != nil {
		return err
	}
	if err := o.validate(); err != nil {
		return err
	}
	if o.Head == nil && o.Origin == nil && len(o.Writing) == 0 {
		if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		return fsyncDir(c.owners())
	}
	return writeRecord(path, &o)
}

// reserve precedes creation of the hidden output, so either GC sees an
// active publication or no output exists yet.
func (c *catalog) reserve(id string, stop bool) (owner, string, error) {
	var previous owner
	var slot string
	err := c.transact(id, func(o *owner) error {
		if o.Deleting {
			return errors.New("checkpoint owner is being deleted")
		}
		previous = *o
		if o.Stop != "" {
			if !stop {
				return errors.New("stopping checkpoint pending")
			}
			slot = o.Stop
			return nil
		}
		slot = uuid.NewString()
		o.Writing = append(o.Writing, slot)
		if stop {
			o.Stop = slot
		}
		return nil
	})
	return previous, slot, err
}

func (c *catalog) promote(id string, ref imageRef) error {
	return c.transact(id, func(o *owner) error {
		if len(o.Writing) == 0 || o.Writing[len(o.Writing)-1] != ref.Slot {
			return errors.New("checkpoint reservation changed")
		}
		o.Head = &ref
		o.Writing = nil
		o.Stop = ""
		return nil
	})
}

func (c *catalog) release(id string) error {
	return c.transact(id, func(o *owner) error {
		if o.Stop != "" {
			return errors.New("CHECKPOINT_PUBLISH_PENDING")
		}
		*o = owner{ID: id}
		return nil
	})
}

// collect never traverses the operator's public namespace. An independently
// published image links every member including the manifest. Public unlink
// and name reuse do not affect the hidden links.
func (c *catalog) collect() (int, error) {
	lock, err := c.fence(true)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	if err := c.verify(c.roots.rw, &c.roots.rwDev); err != nil {
		return 0, err
	}
	owners, err := os.ReadDir(c.owners())
	if err != nil {
		return 0, err
	}
	keep := make(map[string]bool)
	for _, de := range owners {
		if strings.HasPrefix(de.Name(), ".tmp-") {
			continue
		}
		var o owner
		if err := readRecord(filepath.Join(c.owners(), de.Name()), &o); err != nil {
			return 0, err
		}
		if err := o.validate(); err != nil {
			return 0, err
		}
		name := de.Name()
		if len(name) < 37 || !validKey(name[:36]) || name[36:] != fmt.Sprintf("-%x.json", sha256.Sum256([]byte(o.ID))) || o.Head == nil && o.Origin == nil && len(o.Writing) == 0 {
			return 0, errors.New("invalid owner file")
		}
		for _, ref := range []*imageRef{o.Origin, o.Head} {
			if ref != nil {
				keep[ref.Slot] = true
			}
		}
		for _, slot := range o.Writing {
			keep[slot] = true
		}
	}
	entries, err := os.ReadDir(c.store())
	if err != nil {
		return 0, err
	}
	n := 0
	for _, de := range entries {
		slot := de.Name()
		if slot == "namespace" || keep[slot] {
			continue
		}
		if !validKey(slot) || !de.IsDir() {
			return n, fmt.Errorf("unknown entry in generation store %q", slot)
		}
		dir := c.hidden(slot)
		dev := c.roots.rwDev
		fd, err := openCheckpointSubdir(c.roots.rw, &dev, dir)
		if err != nil {
			return n, err
		}
		st, err := checkpointFileStat(fd, "runsc/manifest.json")
		unix.Close(fd)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink == 0 {
				return n, errors.New("invalid retained manifest")
			}
			if st.Nlink > 1 {
				continue
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return n, err
		}
		if err := os.RemoveAll(dir); err != nil {
			return n, err
		}
		n++
	}
	return n, fsyncDir(c.store())
}
