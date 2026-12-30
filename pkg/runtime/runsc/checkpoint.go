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
	"path/filepath"
	"strings"
	"time"

	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
)

// Never sweep a stopped capture owned by a different runtime format.
// Keep the old pair available to finish or explicitly discard it.
func rejectLegacyGenerations(filestore string) error {
	dir := filepath.Join(filestore, ".generations")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("legacy runsc state in %s: drain using the original sandboxd and runsc pair before upgrade", dir)
	}
	return nil
}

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
	if store := c.Options.views; store != nil {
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
	// Validate the value too. Experimental builds listed the same flag
	// but only understood a different spelling. Top-level --help exits
	// before validating global options, whereas flags parses them.
	global := []string{"flags"}
	if automatic {
		global = []string{incrementalModeFlag, "flags"}
	}
	commands := [][]string{global}
	if retained {
		commands = append(commands, []string{"checkpoint", "--help"})
	}
	for _, args := range commands {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = runscCommandEnv(os.Environ())
		cmd.WaitDelay = time.Second
		out, err := cmd.CombinedOutput()
		if err != nil && !(args[0] == "checkpoint" && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 128) {
			return fmt.Errorf("runsc %s lacks required options %v: %w", bin, args, err)
		}
		if args[0] == incrementalModeFlag && !strings.Contains(string(out), "filestores-v2") {
			return fmt.Errorf("runsc %s lacks required incremental filestores-v2 support", bin)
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
