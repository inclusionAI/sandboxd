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

package imageregistry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
)

func TestLocalRegistry(t *testing.T) {
	repo, err := name.NewRepository("origin.example/team/image")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "routes")
	t.Setenv("SANDBOXD_PULL_CONFIG", path)
	for _, host := range []string{"", "origin.example", "http://cache.example", "cache.example/path", "user@cache.example", "cache.example:8443"} {
		data, _ := json.Marshal(map[string]string{repo.Name(): host})
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		want := ""
		if host == "cache.example:8443" {
			want = host
		}
		if got := LocalRegistry(repo); got != want {
			t.Errorf("route %q: got %q, want %q", host, got, want)
		}
	}
}
