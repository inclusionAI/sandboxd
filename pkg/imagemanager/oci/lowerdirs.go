// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
)

// The returned paths are in base-to-top order. Only separately allocated
// trees have lowerdir reservations. Each input layer is already pinned.
func (m *Manager) ensureChainLowerDirs(ctx context.Context, ids []layerDigest, layers []string) (paths []string, refs []string, retErr error) {
	if len(ids) == 0 || len(ids) != len(layers) {
		return nil, nil, fmt.Errorf("invalid layer list: ids=%d paths=%d", len(ids), len(layers))
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	hash := sha256.New()
	for i, digest := range ids {
		if digest == "" || layers[i] == "" {
			return nil, nil, fmt.Errorf("empty layer at index %d", i)
		}
		fmt.Fprintf(hash, "%s\x00", digest)
	}
	stack := fmt.Sprintf("%x", hash.Sum(nil))
	var dirs map[string]string
	plan, known := m.directoryPlans.Get(stack)
	if !known {
		var err error
		plan, dirs, err = planDirectories(ctx, layers)
		if err != nil {
			return nil, nil, err
		}
		m.directoryPlans.Add(stack, plan)
	}
	visible := layers[plan.first:]
	paths = append([]string(nil), visible...)
	counts := make(map[layerDigest]int, len(ids))
	var reserved []string
	defer func() {
		if retErr != nil {
			m.rollbackReservedChainRefs(reserved)
		}
	}()
	reserve := func(key lowerdirKey, build func(string) error) (string, error) {
		path, err := m.getOrCreateChainLowerDir(ctx, key, build)
		if err == nil {
			reserved = append(reserved, string(key))
		}
		return path, err
	}
	if plan.emptyBase {
		// A bind mount would expose the whiteout device itself. Let
		// OverlayFS interpret it against a shared empty bottom layer.
		empty, err := reserve(materializedCachePrefix+"empty", func(tmp string) error { return os.Mkdir(tmp, 0755) })
		if err != nil {
			return nil, nil, err
		}
		return []string{empty, visible[0]}, reserved, nil
	}
	top := len(paths) - 1
	var fold bool
	for i, id := range ids[plan.first:] {
		counts[id]++
		// A folded metadata view already provides a distinct top copy.
		if i == top && plan.view {
			var err error
			fold, err = m.foldDirectoryView(paths, counts[id] > 1)
			if err != nil {
				return nil, nil, err
			}
		}
		if counts[id] == 1 || fold {
			continue
		}
		path, err := reserve(id.repeatKey(counts[id]), func(tmp string) error { return copyLayerTree(ctx, visible[i], tmp) })
		if err != nil {
			return nil, nil, err
		}
		paths[i] = path
	}
	if !plan.view {
		return paths, reserved, nil
	}
	key := lowerdirKey(fmt.Sprintf("%sdirs:%t:%s", materializedCachePrefix, fold, stack))
	path, err := reserve(key, func(tmp string) error {
		if dirs == nil {
			// GC evicted this view. Recompute its source paths under the lock.
			var err error
			_, dirs, err = planDirectories(ctx, layers)
			if err != nil {
				return err
			}
		}
		if fold {
			if err := copyLayerTree(ctx, visible[top], tmp); err != nil {
				return err
			}
		}
		return writeDirectoryView(ctx, tmp, dirs)
	})
	if err != nil {
		return nil, nil, err
	}
	if fold {
		paths[top] = path
	} else {
		paths = append(paths, path)
	}
	return paths, reserved, nil
}

// Keep the original layer count at the OverlayFS limit or when an extra
// directory would force a legacy mount to switch to structured options.
func (m *Manager) foldDirectoryView(paths []string, topRepeats bool) (bool, error) {
	const maxLowerDirs = 500
	if len(paths) >= maxLowerDirs {
		return true, nil
	}
	data, err := buildOverlayMountData(paths)
	if err != nil {
		return false, err
	}
	// Bound the extra separator, /c<decimal uint64>/fs and the escaped root.
	extra := len(overlayPathEscape.Replace(m.chainsDir)) + len(":/c18446744073709551615/fs")
	if topRepeats {
		// The compact path for the last copy has not been allocated yet.
		extra += max(0, extra-1-len(overlayPathEscape.Replace(paths[len(paths)-1])))
	}
	return len(data) < os.Getpagesize() && len(data)+extra >= os.Getpagesize(), nil
}
