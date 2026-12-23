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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func memoryParentDir(state string) (string, error) {
	var dir string
	b, err := os.ReadFile(filepath.Join(state, "latest.json"))
	if err == nil {
		var head struct{ Remote string }
		if err = json.Unmarshal(b, &head); err != nil {
			return "", err
		}
		dir = head.Remote
	} else if errors.Is(err, os.ErrNotExist) {
		b, err = os.ReadFile(filepath.Join(state, "origin"))
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		dir = filepath.Dir(string(b))
		if _, err := os.Stat(filepath.Join(state, "pin")); err == nil {
			dir = string(b)
		} else if !os.IsNotExist(err) {
			return "", err
		}
	} else {
		return "", err
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("invalid memory origin")
	}
	return dir, nil
}

// The optional memory receipt distinguishes a composed pages.img from legacy
// (also complete) images for which runsc has no reusable tracking epoch.
type completeMemoryReceipt struct {
	Generation string `json:"generation"`
	Memory     *struct {
		MainBytes      int64 `json:"mainBytes"`
		CapturedBytes  int64 `json:"capturedBytes"`
		InheritedBytes int64 `json:"inheritedBytes"`
	} `json:"memory"`
}

func readCompleteMemoryReceipt(root *os.Root) (completeMemoryReceipt, error) {
	var r completeMemoryReceipt
	b, err := root.ReadFile("incremental.json")
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(b, &r)
	return r, err
}

func (r completeMemoryReceipt) validatePages(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	m := r.Memory
	if !st.Mode().IsRegular() || r.Generation == "" ||
		m.MainBytes < 0 || m.MainBytes > st.Size() ||
		m.InheritedBytes < 0 || m.InheritedBytes > m.MainBytes ||
		m.CapturedBytes != st.Size()-m.InheritedBytes {
		return fmt.Errorf("invalid complete memory receipt for %s", f.Name())
	}
	return nil
}

func openCompleteMemoryParent(dir string) (completeMemoryReceipt, *os.File, error) {
	var r completeMemoryReceipt
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil, nil
	}
	if err != nil {
		return r, nil, err
	}
	defer root.Close()
	r, err = readCompleteMemoryReceipt(root)
	if err != nil || r.Memory == nil {
		return r, nil, err
	}
	f, err := root.Open(checkpointPagesName)
	if errors.Is(err, os.ErrNotExist) {
		// Deletion raced parent selection. Ask runsc for a full capture.
		return completeMemoryReceipt{}, nil, nil
	}
	if err != nil {
		return r, nil, err
	}
	if err := r.validatePages(f); err != nil {
		f.Close()
		return r, nil, err
	}
	return r, f, nil
}
