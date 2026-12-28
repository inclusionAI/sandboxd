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

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/internal/util"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"golang.org/x/sync/singleflight"
	"golang.org/x/sys/unix"
)

// The storage owner reserves immutable artifacts/<UUID> directories and
// fences their reclamation. Only descriptor bindings live on the node.
const refFile = runtimecore.CheckpointDependenciesFile

type checkpointViews struct {
	roots            checkpointRoots
	local, namespace string
	checks           singleflight.Group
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
	Filestores               []fileID
}

type inputs struct {
	ID           string
	Origin, Head *imageRef
	Stop         string
}

type binding struct {
	runtimecore.CheckpointDependencies
	Image imageRef `json:"binding"`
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

func (c *checkpointViews) verify(root string) error {
	_, err, _ := c.checks.Do(root, func() (any, error) {
		key, err := readScope(root)
		if err != nil {
			return nil, err
		}
		if key != c.namespace {
			return nil, errors.New("checkpoint namespace changed")
		}
		return nil, nil
	})
	return err
}

func readScope(root string) (string, error) {
	f, err := os.OpenFile(filepath.Join(root, "store-scope"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := identityOf(f); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, 37))
	if err != nil {
		return "", err
	}
	if !validKey(string(data)) {
		return "", errors.New("invalid checkpoint storage scope")
	}
	return string(data), nil
}

func (c *checkpointViews) path(id string) string {
	return filepath.Join(c.local, fmt.Sprintf("%x.json", sha256.Sum256([]byte(id))))
}

func (c *checkpointViews) load(id string) (inputs, error) {
	var in inputs
	if err := readRecord(c.path(id), &in); errors.Is(err, os.ErrNotExist) {
		return inputs{ID: id}, nil
	} else if err != nil {
		return inputs{}, err
	}
	if in.ID != id || (in.Stop != "" && !validKey(in.Stop)) {
		return inputs{}, errors.New("invalid checkpoint bindings")
	}
	for _, ref := range []*imageRef{in.Head, in.Origin} {
		if ref != nil && (!validKey(ref.Slot) || ref.Generation == "" || ref.Digest == "" || ref.Filestores == nil || len(ref.Filestores) > maxFileBackedTmpfsMounts+1) {
			return inputs{}, errors.New("invalid checkpoint source")
		}
	}
	return in, nil
}

func (c *checkpointViews) release(id string) error {
	if err := os.Remove(c.path(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fsyncDir(c.local)
}

func (c *checkpointViews) stopping(id string) (bool, error) {
	in, err := c.load(id)
	return in.Stop != "", err
}
