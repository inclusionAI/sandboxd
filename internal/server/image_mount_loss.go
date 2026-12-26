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

package server

import (
	"context"
	"fmt"
	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
)

func (h *sandboxService) handleNydusRootLoss(ctx context.Context, path string) error {
	for _, sb := range h.nydusRootUsers(path) {
		if err := h.sandboxManager.NotifyImageMountLoss(ctx, sb); err != nil {
			return fmt.Errorf("checkpoint mount loss for sandbox %s: %w", sb.Metadata.ID, err)
		}
	}
	return nil
}

// Capture concrete sandbox attempts while the image manager's write lease
// blocks Starts on this root. After a remount the same path can serve new
// attempts; the exit monitor receives only the captured attempt.
func (h *sandboxService) nydusRootUsers(path string) []*sandbox.Sandbox {
	var affected []*sandbox.Sandbox
	h.fsMgr.mu.Lock()
	defer h.fsMgr.mu.Unlock()
	for id, root := range h.fsMgr.sandboxRootfs {
		if root == nil || root.RootFS == nil || root.RootFS.Config().SrcType != runtime.RootfsSrcType_IMAGE ||
			root.RootFS.Path() != path {
			continue
		}
		if sb, err := h.sandboxManager.Get(id); err == nil && sandbox.HandlesNydusRootLoss(sb.Metadata.GetRuntimeHandler()) {
			affected = append(affected, sb)
		}
	}
	return affected
}
