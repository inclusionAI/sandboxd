// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"archive/tar"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// A tar may name a file without declaring its parent directories. Keep the
// distinction outside fs so that no bookkeeping files appear in the image.
type directoryIndex struct {
	implicit map[string]bool
	opaque   map[string]bool
}

func newDirectoryIndex() directoryIndex {
	return directoryIndex{implicit: make(map[string]bool), opaque: make(map[string]bool)}
}

const directoryIndexName = "directories"

// Only for new reservations. Recovery of an existing mount must honor its
// recorded paths even if it predates the index.
func layerReady(layer string) bool {
	return layer != "" && pathExists(layer) && pathExists(filepath.Join(filepath.Dir(layer), directoryIndexName))
}

func (idx directoryIndex) save(root string) error {
	// NUL framing preserves arbitrary Linux filename bytes, including non-UTF8.
	var b strings.Builder
	for name := range idx.implicit {
		b.WriteString("i" + name + "\x00")
	}
	for name := range idx.opaque {
		b.WriteString("o" + name + "\x00")
	}
	return os.WriteFile(filepath.Join(root, directoryIndexName), []byte(b.String()), 0600)
}

func readDirectoryIndex(layer string) (directoryIndex, error) {
	idx := newDirectoryIndex()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(layer), directoryIndexName))
	if err != nil {
		return idx, err
	}
	for rest := string(data); rest != ""; {
		entry, tail, ok := strings.Cut(rest, "\x00")
		if !ok || len(entry) < 2 || !filepath.IsLocal(entry[1:]) || filepath.Clean(entry[1:]) != entry[1:] {
			return idx, fmt.Errorf("invalid directory index for %s", layer)
		}
		switch entry[0] {
		case 'i':
			idx.implicit[entry[1:]] = true
		case 'o':
			idx.opaque[entry[1:]] = true
		default:
			return idx, fmt.Errorf("unknown directory record for %s", layer)
		}
		rest = tail
	}
	return idx, nil
}

// Delay chmod, chown and timestamps until children are complete. In particular
// setgid must not leak onto synthesized subdirectories based on tar order.
func finishDirectories(ctx context.Context, root *os.Root, headers map[string]*tar.Header) error {
	names := make([]string, 0, len(headers))
	for name := range headers {
		if name != "." {
			names = append(names, name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if headers["."] != nil {
		names = append(names, ".")
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("layer directory replaced: %s", name)
		}
		if err := applyMetadata(root, name, headers[name]); err != nil {
			return err
		}
	}
	return nil
}

// For each implicit directory, inspect only visible ancestors. A non-directory
// (including a whiteout) cuts off this path. An opaque directory cuts off its
// children, but can itself inherit metadata.
type directoryView struct {
	source string
	floor  int
}

func inheritedDirectories(ctx context.Context, layers []string) (map[string]string, error) {
	indexes := make([]directoryIndex, len(layers))
	candidates := map[string]bool{}
	for i, layer := range layers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		idx, err := readDirectoryIndex(layer)
		if err != nil {
			return nil, err
		}
		indexes[i] = idx
		for name := range idx.implicit {
			for !candidates[name] {
				candidates[name] = true
				name = filepath.Dir(name)
			}
		}
	}
	// Most layers declare all non-root directories. If there are no
	// implicit children, root inheritance needs no per-layer filesystem walk.
	if len(candidates) == 0 {
		return nil, nil
	}
	if len(candidates) == 1 {
		if indexes[len(layers)-1].implicit["."] {
			for i := len(layers) - 2; i >= 0; i-- {
				if !indexes[i].implicit["."] {
					return map[string]string{".": layers[i]}, nil
				}
			}
		}
		return nil, nil
	}
	names := []string{"."}
	for name := range candidates {
		if name != "." {
			names = append(names, name)
		}
	}
	sort.Strings(names[1:])
	views := make(map[string]directoryView, len(names))
	overrides := make(map[string]string)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parent := filepath.Dir(name)
		view := directoryView{}
		if name != "." {
			if views[parent].source == "" {
				continue
			}
			view.floor = views[parent].floor
		}
		var first string
		parentFloor := view.floor
		for i := len(layers) - 1; i >= parentFloor; i-- {
			source := filepath.Join(layers[i], name)
			info, err := os.Lstat(source)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				view.floor = max(view.floor, i+1)
				break
			}
			if first == "" {
				first = source
			}
			if indexes[i].opaque[name] {
				view.floor = max(view.floor, i)
			}
			if view.source == "" && !indexes[i].implicit[name] {
				view.source = source
			}
			if view.source != "" && view.floor > parentFloor {
				break
			}
		}
		if view.source == "" {
			view.source = first
		}
		views[name] = view
		if view.source != first {
			// Every ancestor in the metadata tree must also use its visible mode.
			for {
				overrides[name] = views[name].source
				if name == "." {
					break
				}
				name = filepath.Dir(name)
			}
		}
	}
	return overrides, nil
}

func writeDirectoryView(ctx context.Context, root string, dirs map[string]string) error {
	names := make([]string, 0, len(dirs))
	for name := range dirs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			return err
		}
		if name != "." {
			names = append(names, name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	names = append(names, ".")
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := os.Lstat(dirs[name])
		if err != nil {
			return err
		}
		target := filepath.Join(root, name)
		// Overlay markers belong only to the original layer. Copying an opaque
		// marker to this tree would hide the layer's own children.
		if err := copyOwnership(target, info); err != nil {
			return err
		}
		if err := os.Chmod(target, layerMode(info.Mode())); err != nil {
			return err
		}
		if err := copyTimes(target, info); err != nil {
			return err
		}
	}
	return nil
}
