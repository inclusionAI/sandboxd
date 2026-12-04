// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"

	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"github.com/inclusionAI/sandboxd/pkg/runtime"
)

// BundleRecovery discovers the bundles present at startup. A successful
// observation removes an ID from the retry set. Unreadable entries stay in
// the inventory until the backend can establish ownership and state.
type BundleRecovery struct {
	// Lifecycle operations take the same per-ID lock as discovery.
	keyedlock.Locks
	mu      sync.Mutex
	pending map[string]struct{}
}

func (r *BundleRecovery) candidates(root string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, fmt.Errorf("enumerate runtime bundles: %w", err)
		}
		r.pending = make(map[string]struct{}, len(entries))
		for _, entry := range entries {
			if entry.IsDir() {
				r.pending[entry.Name()] = struct{}{}
			}
		}
	}
	return slices.Collect(maps.Keys(r.pending)), nil
}

// Forget retires a completed or deleted attempt while holding its ID lock.
func (r *BundleRecovery) Forget(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pending, id)
}

func (r *BundleRecovery) Retry(ctx context.Context, root string, observe func(string) error) ([]*runtime.State, error) {
	ids, err := r.candidates(root)
	if err != nil {
		return nil, err
	}
	var unknown []*runtime.State
	for _, id := range ids {
		unlock, err := r.Acquire(ctx, id)
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		_, pending := r.pending[id]
		r.mu.Unlock()
		if pending {
			if err := observe(id); err != nil {
				unknown = append(unknown, runtime.UnknownState(id, err))
			} else {
				r.Forget(id)
			}
		}
		unlock()
	}
	return unknown, nil
}
