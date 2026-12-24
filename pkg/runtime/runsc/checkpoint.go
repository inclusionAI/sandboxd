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
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
)

func fsyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// CheckpointPending fences deletion and allows a stopped runtime to replay.
func (r *Handler) CheckpointPending(id string) (bool, error) {
	c, ok := r.runsc.(*Client)
	if !ok || !c.Options.AutomaticCheckpoints {
		return false, nil
	}
	if store := c.Options.catalog; store != nil {
		if stop, err := store.stopping(id); stop || err != nil {
			return stop, err
		}
	}
	pending, err := c.hasStopIntent(id)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return pending, err
}

func writeCheckpointHosts(bundle, dst string) error {
	state, seed, err := managedHostsCheckpointMaterial(bundle)
	if err != nil || state == nil {
		return err
	}
	if privateManagedHosts(state) {
		if err := writeHostsSeed(dst, seed); err != nil {
			return err
		}
	}
	return runtimecore.WriteManagedHostsState(dst, state)
}

func probeRunscFlags(ctx context.Context, bin string, demand, unit, automatic, retained bool) error {
	if !demand && !unit && !automatic {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	flags := make(map[string]bool)
	// Top-level help lists only common flags. The checkpoint command
	// prints its own options and exits with status 128.
	for _, args := range [][]string{{"--help"}, {"flags"}, {"checkpoint", "--help"}} {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.WaitDelay = time.Second
		out, err := cmd.CombinedOutput()
		if err != nil && !(len(args) == 2 && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 128) {
			return fmt.Errorf("probe runsc %v: %w", args, err)
		}
		for line := range strings.Lines(string(out)) {
			fields := strings.Fields(line)
			if len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
				flags[fields[0]] = true
			}
		}
	}
	for _, check := range []struct {
		enabled bool
		name    string
	}{
		{automatic, "checkpoint-mode"}, {retained, "copy-sources"}, {demand, "restore-page-prefetch"}, {unit, "restore-map-unit"},
	} {
		if check.enabled && !flags["-"+check.name] && !flags["--"+check.name] {
			return fmt.Errorf("runsc %s lacks required --%s", bin, check.name)
		}
	}
	return nil
}
