// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkmanager

import "sync"

// The full serialized key is the capability, including owner and token.
// A single critical section covers the entire copy, even when replacement
// tokens hash differently. This is a leaf lock: never acquire manager locks,
// storeMu, queue locks or perform I/O while holding it.
type activeInterfaces struct {
	mu      sync.Mutex
	entries map[string]struct{}
	copied  func(string) // optional test barrier during enumeration
}

func (a *activeInterfaces) add(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.entries == nil {
		a.entries = make(map[string]struct{})
	}
	a.entries[key] = struct{}{}
}

func (a *activeInterfaces) remove(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.entries[key]
	delete(a.entries, key)
	return ok
}

func (a *activeInterfaces) has(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.entries[key]
	return ok
}

func (a *activeInterfaces) snapshot() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	keys := make([]string, 0, len(a.entries))
	for key := range a.entries {
		keys = append(keys, key)
		if a.copied != nil {
			a.copied(key)
		}
	}
	return keys
}

func (a *activeInterfaces) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.entries)
}

func (a *activeInterfaces) clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.entries)
}
