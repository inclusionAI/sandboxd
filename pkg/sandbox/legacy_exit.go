// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"errors"

	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
)

var errLegacyInventoryPending = errors.New("waiting for owning runtime inventory to verify legacy exit 128")

// Old managers also wrote exit 128 when runtime Wait failed. Keep the original
// checkpoint until the owning runtime can distinguish a real exit from a live
// sandbox. Once seen running, this attempt can never use the old exit again.
type legacyExitStatus struct {
	*statusStorage
	// Protected by the storage lock. Inventory pending, a checkpoint error,
	// or nil when the status is ready for ordinary Wait semantics.
	pending error
}

func (s *legacyExitStatus) Get() Status {
	s.RLock()
	defer s.RUnlock()
	view := deepCopyOf(s.status)
	view.legacyWaitErr = s.pending
	if s.pending == errLegacyInventoryPending {
		view.Unknown = true
		view.Pid = -1
		view.FinishedAt = ""
		view.ExitCode = -1
	}
	return view
}

func (s Status) canMonitorExit() bool {
	return s.legacyWaitErr != errLegacyInventoryPending && !s.hasExitResult()
}

func (s *legacyExitStatus) needsCheckpoint() bool {
	s.RLock()
	defer s.RUnlock()
	return s.pending != nil && s.pending != errLegacyInventoryPending
}

// Only a successful inventory can verify an old exit. A pending write can
// retry independently using the running observation already held in memory.
func (s *legacyExitStatus) reconcile(state *svc.State, polled bool) (observedRunning bool, err error) {
	s.Lock()
	defer s.Unlock()
	if !polled {
		if s.pending != nil && s.pending != errLegacyInventoryPending {
			s.pending = s.checkpoint(s.status, true)
			return false, s.pending
		}
		return false, nil
	}
	if s.pending == errLegacyInventoryPending {
		if state != nil && state.Status != svc.SandboxStatusExited && state.Status != svc.SandboxStatusRunning {
			return false, nil
		}
		s.pending = nil
	}
	observedRunning = s.status.ambiguousLegacyExit() && state != nil && state.Status == svc.SandboxStatusRunning
	next := UpdateStatusByState(state, s.status)
	err = s.checkpoint(next, s.pending != nil)
	if observedRunning && err != nil {
		// Start observing the real exit now, including while the bundle is
		// read-only. Keep Wait retryable until a checkpoint succeeds.
		s.status = next
	}
	if observedRunning || s.pending != nil {
		s.pending = err
	}
	return observedRunning, err
}

func (s *legacyExitStatus) UpdateSync(update UpdateFunc) error {
	s.Lock()
	defer s.Unlock()
	next, err := update(s.status)
	if err != nil {
		return err
	}
	if err := s.checkpoint(next, s.pending != nil && s.pending != errLegacyInventoryPending); err != nil {
		return err
	}
	if !next.ambiguousLegacyExit() {
		s.pending = nil
	}
	return nil
}
