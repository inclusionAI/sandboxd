// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"errors"
	"fmt"

	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
)

var (
	errLegacyInventoryPending  = errors.New("waiting for owning runtime inventory to verify legacy exit 128")
	errLegacyCheckpointPending = errors.New("waiting to checkpoint the running observation")
)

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
	if errors.Is(s.pending, errLegacyInventoryPending) {
		view.Unknown = true
		view.Pid = -1
		view.FinishedAt = ""
		view.ExitCode = -1
	}
	return view
}

func (s Status) canMonitorExit() bool {
	return !errors.Is(s.legacyWaitErr, errLegacyInventoryPending) && !s.hasExitResult()
}

func (s *legacyExitStatus) needsCheckpoint() bool {
	s.RLock()
	defer s.RUnlock()
	return s.pending != nil && !errors.Is(s.pending, errLegacyInventoryPending)
}

// observe consumes a successful inventory. Publish running in memory before
// touching disk so the monitor can collect a process exit even during slow I/O.
func (s *legacyExitStatus) observe(state *svc.State) bool {
	s.Lock()
	defer s.Unlock()
	switch {
	case state == nil || state.Status == svc.SandboxStatusExited:
		if errors.Is(s.pending, errLegacyInventoryPending) {
			s.pending = nil
		}
	case state.Status == svc.SandboxStatusRunning && s.status.ambiguousLegacyExit():
		s.status = UpdateStatusByState(state, s.status)
		s.pending = errLegacyCheckpointPending
		return true
	case s.status.ambiguousLegacyExit():
		s.pending = fmt.Errorf("%w: runtime entry exists with status %q", errLegacyInventoryPending, state.Status)
		if state.ObservationError != nil {
			s.pending = fmt.Errorf("%w: %w", s.pending, state.ObservationError)
		}
	}
	return false
}

func (s *legacyExitStatus) UpdateSync(update UpdateFunc) error {
	s.Lock()
	defer s.Unlock()
	next, err := update(s.status)
	if err != nil {
		return err
	}
	correcting := s.pending != nil && !errors.Is(s.pending, errLegacyInventoryPending)
	err = s.checkpoint(next, correcting)
	if correcting || (err == nil && !next.ambiguousLegacyExit()) {
		s.pending = err
	}
	return err
}
