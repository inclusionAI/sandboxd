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

package imagemanager

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
)

func TestModuleImageConversion(t *testing.T) {
	cfg := Config{
		Root:              t.TempDir(),
		DisableCgroup:     true,
		OSSTemplate:       "../../configs/oss.json",
		OSSAuthsPath:      "../../configs/oss_auths.json",
		NydusTemplate:     "../../configs/registry.json",
		RegistryAuthsPath: "../../configs/registry_auths.json",
		NydusSuffix:       "-custom",
	}
	// Existing deployments may use a custom suffix without a BuildKit endpoint.
	mod, err := NewModule(cfg)
	require.NoError(t, err)
	require.Nil(t, mod.conversion)
	mod.Stop()

	cfg.Conversion = conversion.Config{
		Enabled:           true,
		BuildkitEndpoint:  "https://buildctl.example.com",
		BuildkitTokenFile: "/etc/sandboxd/buildkit/token",
	}
	_, err = NewModule(cfg)
	require.ErrorContains(t, err, "nydus_suffix")

	cfg.NydusSuffix = conversion.NydusSuffix
	mod, err = NewModule(cfg)
	require.NoError(t, err)
	defer mod.Stop()
	require.NotNil(t, mod.conversion)
}
