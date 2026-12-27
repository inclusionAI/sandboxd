// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"context"
	"errors"
	"fmt"
	"math"

	"golang.org/x/sys/unix"
)

const pidfsMagic = 0x50494446

var errSentryStopped = errors.New("runsc sentry stopped without a workload exit status")

// A failed control RPC alone says nothing about the guest's lifetime. Use the
// same root-container record that supplied the socket for this Wait attempt.
func (s *containerState) waitError(ctx context.Context, id string, cause error) error {
	if ctx.Err() != nil || id == "" || s.ID != id || s.Sandbox.ID != id {
		return cause
	}
	if s.Status != "running" && s.Status != "stopped" {
		return cause
	}
	// pidfd_open takes a signed 32-bit pid_t, even on 64-bit hosts.
	if s.Sandbox.Pid <= 0 || s.Sandbox.Pid > math.MaxInt32 {
		return cause
	}
	stopped, err := sentryStopped(s.Sandbox.Pid, s.Sandbox.PidIdentity)
	if err != nil {
		return errors.Join(cause, fmt.Errorf("check runsc sentry for %s: %w", id, err))
	}
	if stopped {
		return fmt.Errorf("%w: %w", errSentryStopped, cause)
	}
	return cause
}

// Match runsc/specutils.ProcessIdentity: on pidfs the inode identifies the
// process across PID reuse. With no recorded identity a live PID is ambiguous.
// The pidfd pins the same process across the identity and readiness checks.
func sentryStopped(pid int, identity uint64) (bool, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	// With a validated positive PID and zero flags, a non-leader thread
	// reusing the sentry PID yields EINVAL or ENOENT depending on the kernel.
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	if identity != 0 {
		var fs unix.Statfs_t
		if err := unix.Fstatfs(fd, &fs); err != nil {
			return false, err
		}
		if fs.Type == pidfsMagic {
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				return false, err
			}
			if st.Ino != identity {
				return true, nil
			}
		}
	}

	// An exited but unreaped sentry still has a PID and a readable pidfd.
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(fds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		return fds[0].Revents&unix.POLLIN != 0, nil
	}
}
