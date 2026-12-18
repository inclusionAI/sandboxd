// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/inclusionAI/sandboxd/pkg/errord"
)

// A PID can outlive the process that sandboxd recorded. Probe both the
// executable and the sandbox-specific arguments before sending a signal.
type processIdentity struct {
	pid     int
	matches func(string, []string) (bool, error)
}

func (state firecrackerPersistedState) vmm(binary string) processIdentity {
	return processIdentity{state.PID, func(executable string, args []string) (bool, error) {
		if filepath.Clean(args[0]) != filepath.Clean(binary) || executable != filepath.Clean(binary) {
			return false, nil
		}
		var api, id string
		for index, arg := range args {
			switch {
			case arg == "--api-sock" && index+1 < len(args):
				api = args[index+1]
			case strings.HasPrefix(arg, "--api-sock="):
				api = strings.TrimPrefix(arg, "--api-sock=")
			case arg == "--id" && index+1 < len(args):
				id = args[index+1]
			case strings.HasPrefix(arg, "--id="):
				id = strings.TrimPrefix(arg, "--id=")
			}
		}
		return api != "" && filepath.Clean(api) == filepath.Clean(state.APIPath) && id != "" && id == state.ID, nil
	}}
}

// false, nil means the recorded process is gone or the PID has a different
// owner. An inspection failure leaves the result unknown. In particular, a
// missing procfs file by itself does not establish that the PID disappeared.
func (p processIdentity) running() (bool, error) {
	if p.pid <= 1 {
		return false, nil
	}
	executable, args, err := readProcessIdentity(p.pid)
	if err == nil && len(args) != 0 {
		var matches bool
		matches, err = p.matches(executable, args)
		if err == nil {
			return matches, nil
		}
	}
	if err == nil || errors.Is(syscall.Kill(p.pid, 0), syscall.ESRCH) {
		return false, nil
	}
	// Preserve the diagnostic without turning a missing procfs entry into
	// a caller-visible "sandbox not found" error.
	return false, fmt.Errorf("inspect process identity for pid %d: %v: %w", p.pid, err, errord.ErrUnavailable)
}

func readProcessIdentity(pid int) (string, []string, error) {
	if err := syscall.Kill(pid, 0); err != nil {
		return "", nil, err
	}
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return "", nil, err
	}
	end := strings.LastIndexByte(string(stat), ')')
	if !strings.HasPrefix(string(stat), strconv.Itoa(pid)+" (") || end < 0 || len(stat) <= end+2 || stat[end+1] != ' ' {
		return "", nil, fmt.Errorf("incomplete %s/stat", dir)
	}
	if stat[end+2] == 'Z' || stat[end+2] == 'X' {
		return "", nil, nil
	}
	executable, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil {
		return "", nil, err
	}
	cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return "", nil, err
	}
	if len(cmdline) == 0 || cmdline[0] == 0 || cmdline[len(cmdline)-1] != 0 {
		return "", nil, fmt.Errorf("incomplete %s/cmdline", dir)
	}
	return filepath.Clean(strings.TrimSuffix(executable, " (deleted)")), strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00"), nil
}

func (p processIdentity) stop(ctx context.Context, grace time.Duration) error {
	if grace > 0 {
		if err := p.waitForExit(ctx, 0, grace); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return err
		}
		logrus.WithFields(logrus.Fields{"pid": p.pid, "grace_ms": grace.Milliseconds()}).Warn("firecracker shutdown grace expired before SIGTERM")
	}
	if err := p.waitForExit(ctx, syscall.SIGTERM, 500*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		return err
	}
	return p.waitForExit(ctx, syscall.SIGKILL, time.Second)
}

// Send the requested signal once identity is confirmed. Retry unknown reads
// within the same bounded window, including before the first signal.
func (p processIdentity) waitForExit(ctx context.Context, sig syscall.Signal, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	sent := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		running, err := p.running()
		if err == nil {
			if !running {
				return nil
			}
			if sig != 0 && !sent {
				pid := p.pid
				if group, pgErr := syscall.Getpgid(pid); pgErr == nil && group == pid {
					pid = -pid
				}
				if err := syscall.Kill(pid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
					return fmt.Errorf("signal pid %d (%s): %w", p.pid, sig, err)
				}
				sent = true
			}
		}
		if !time.Now().Before(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("pid %d did not exit: %w", p.pid, context.DeadlineExceeded)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
