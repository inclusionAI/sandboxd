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

package registryauth

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
)

// Entry represents authentication credentials for a registry.
type Entry struct {
	Auth string `json:"Auth"`
}

// Config maps registry hosts/repos to their authentication credentials.
type Config map[string]Entry

// Load reads and parses a registry auths file.
func Load(path string) (Config, error) {
	entries, err := loadEntries(path)
	if err != nil {
		return nil, err
	}
	return normalizeEntries(entries), nil
}

// LoadEntry matches exactKey against the file's original keys. If it is
// absent or unspecified, it tries normalized fallback keys in order.
func LoadEntry(path, exactKey string, fallbackKeys ...string) (Entry, error) {
	entries, err := loadEntries(path)
	if err != nil {
		return Entry{}, err
	}
	if exactKey != "" {
		if entry, ok := entries[exactKey]; ok {
			return entry, nil
		}
	}
	auths := normalizeEntries(entries)
	for _, key := range fallbackKeys {
		if entry := auths[key]; entry.Auth != "" {
			return entry, nil
		}
	}
	return Entry{}, nil
}

func loadEntries(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read registry auths file: %w", err)
	}
	entries, err := parseEntries(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse registry auths file: %w", err)
	}
	return entries, nil
}

// Parse supports both:
// 1) flat format: {"registry.host": {"Auth": "..."}}
// 2) docker config format: {"auths": {"registry.host": {"auth": "..."}}}
func Parse(data []byte) (Config, error) {
	entries, err := parseEntries(data)
	if err != nil {
		return nil, err
	}
	return normalizeEntries(entries), nil
}

func parseEntries(data []byte) (Config, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}

	entries := root
	for key, raw := range root {
		if strings.EqualFold(key, "auths") {
			var dockerAuths map[string]json.RawMessage
			if err := json.Unmarshal(raw, &dockerAuths); err != nil {
				return nil, fmt.Errorf("invalid auths section: %w", err)
			}
			entries = dockerAuths
			break
		}
	}

	result := make(Config, len(entries))
	for key, raw := range entries {
		entry, err := parseEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid auth entry for %q: %w", key, err)
		}
		result[key] = entry
	}
	return result, nil
}

func normalizeEntries(entries Config) Config {
	result := make(Config, len(entries))
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		normalizedKey := normalizeKey(key)
		if normalizedKey == "" {
			continue
		}

		entry := entries[key]
		// Keep non-empty auth when multiple keys normalize to the same target.
		if prev, ok := result[normalizedKey]; ok && prev.Auth != "" && entry.Auth == "" {
			continue
		}
		result[normalizedKey] = entry
	}

	return result
}

type rawEntry struct {
	AuthUpper string `json:"Auth"`
	AuthLower string `json:"auth"`
}

func parseEntry(raw json.RawMessage) (Entry, error) {
	var entry rawEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return Entry{}, err
	}

	auth := entry.AuthUpper
	if auth == "" {
		auth = entry.AuthLower
	}
	return Entry{Auth: auth}, nil
}

func normalizeKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	key = strings.TrimSuffix(key, "/")

	// Docker configs may store keys as URLs (for example index.docker.io/v1).
	if strings.HasPrefix(key, "http://") || strings.HasPrefix(key, "https://") {
		u, err := url.Parse(key)
		if err == nil && u.Host != "" {
			path := strings.Trim(u.Path, "/")
			if path == "" || path == "v1" || path == "v2" {
				return u.Host
			}
			return u.Host + "/" + path
		}
	}

	return key
}
