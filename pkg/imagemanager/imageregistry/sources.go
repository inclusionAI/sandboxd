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
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
)

// LocalRegistry returns the optional registry authority for an exact repository.
// A missing or invalid mapping leaves the existing pull path in control.
func LocalRegistry(repo name.Repository) string {
	path := os.Getenv("SANDBOXD_PULL_CONFIG")
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	var routes map[string]string
	if err != nil || json.Unmarshal(data, &routes) != nil {
		return ""
	}
	host := routes[repo.Name()]
	if _, err := name.NewRegistry(host, name.StrictValidation); err != nil || strings.ContainsAny(host, "/?#@") || host == repo.RegistryStr() {
		return ""
	}
	return host
}
