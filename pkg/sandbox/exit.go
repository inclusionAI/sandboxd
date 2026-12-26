// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/avast/retry-go/v4"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/sirupsen/logrus"
)

var errManagerStopped = fmt.Errorf("sandbox manager stopped: %w", errord.ErrUnavailable)

// Each observation is immutable once done closes. Waiters keep the result
// of the observation they joined, even after a retry or sandbox ID reuse.
type exitObservation struct {
	done   chan struct{}
	status Status
	err    error
}

type exitNotifier struct {
	mu      sync.Mutex
	current *exitObservation
	final   bool
}

func newExitNotifier() *exitNotifier {
	return &exitNotifier{current: &exitObservation{done: make(chan struct{})}}
}

func (n *exitNotifier) observation() *exitObservation {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.current
}

// During backoff a caller can still see the previous failure. Once the
// monitor retries, new callers wait for that observation.
func (n *exitNotifier) beginRetry() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.final && n.current.err != nil {
		n.current = &exitObservation{done: make(chan struct{})}
	}
}

func (n *exitNotifier) publish(s Status, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.final {
		return
	}
	if n.current.err != nil {
		// Deletion, shutdown or SetExit may arrive during retry backoff.
		n.current = &exitObservation{done: make(chan struct{})}
	}
	n.current.status, n.current.err = s, err
	n.final = err == nil || err == errord.ErrNotFound || err == errManagerStopped
	close(n.current.done)
}

func exitTimestamp(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.Format(time.RFC3339Nano)
}

func (m *Manager) monitorExit(ctx context.Context, sb *Sandbox, n *exitNotifier, handler svc.Handler) {
	id, cgroupName, oomEvent := sb.Metadata.ID, sandboxCgroupPath(sb.Spec), sb.oomEvent
	if oomEvent == nil {
		// A recovered terminal record did not subscribe at load time. An
		// inventory correction can make this monitor responsible for OOM again.
		oomEvent = m.subscribeOOM(id, cgroupName)
	}
	// Retry the failed operation only. Once observed, retain the exact exit and
	// timestamp across storage failures without asking the runtime a second time.
	var exit svc.Exit
	var oom bool
	var finishedAt string
	var err error
	retryDelay := time.Second
	for ctx.Err() == nil {
		n.beginRetry()
		if finishedAt == "" {
			exit, err, oom = m.waitRuntimeOrOOM(ctx, id, cgroupName, oomEvent, handler)
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, cgroupmanager.ErrStaleOOMLease) {
				// Cleanup released this lease. Retry runtime Wait without
				// consulting the cgroup's subsequent owner.
				oomEvent = nil
			}
			if err == nil {
				logrus.Infof("wait sandbox %s finished, err: %v, exit: %+v, oom: %v", id, err, exit, oom)
				finishedAt = exitTimestamp(exit.ExitedAt)
				oomEvent = nil
				retryDelay = time.Second
			} else {
				err = fmt.Errorf("runtime wait for %s: %w: %w", id, errord.ErrUnavailable, err)
				n.publish(Status{}, err)
			}
		}
		if finishedAt != "" {
			err = m.setExit(ctx, id, n, exit, finishedAt, oom)
			if err == nil || ctx.Err() != nil || errors.Is(err, errord.ErrNotFound) {
				return
			}
		}
		logrus.WithError(err).Warnf("retrying exit observation for %s", id)
		select {
		case <-ctx.Done():
			return
		case <-oomEvent:
		case <-time.After(retryDelay):
			retryDelay = min(2*retryDelay, 30*time.Second)
		}
	}
}

// HandlesNydusRootLoss reports whether a runtime participates in Nydus root recovery.
func HandlesNydusRootLoss(runtimeName string) bool {
	return runtimeName == config.RuntimeNameRunc || runtimeName == config.RuntimeNameRunsc
}

// NotifyImageMountLoss records the captured attempt before allowing remount.
// The notification can also wait for the monitor of a retained Start.
func (m *Manager) NotifyImageMountLoss(ctx context.Context, sb *Sandbox) error {
	if sb.imageMountLoss == nil {
		return nil
	}
	unlock, err := m.statusLocks.Acquire(ctx, sb.Metadata.ID)
	if err != nil {
		return err
	}
	defer unlock()
	current := m.liveImageMountAttempt(sb)
	if current == nil {
		return nil
	}
	if err := current.Status.UpdateSync(func(s Status) (Status, error) {
		s.ImageMountStopPending = true
		return s, nil
	}); err != nil {
		return err
	}
	select {
	case current.imageMountLoss <- struct{}{}:
		m.startMonitorGoroutine(current.Metadata, make(chan struct{}))
	default:
	}
	return nil
}

// The caller holds the sandbox's status lock.
func (m *Manager) liveImageMountAttempt(sb *Sandbox) *Sandbox {
	current, ok := m.sandboxes.Get(sb.Metadata.ID)
	if !ok || current.imageMountLoss != sb.imageMountLoss || current.Status == nil || current.Status.Get().hasExitResult() {
		return nil
	}
	return current
}

func (m *Manager) stopAfterImageMountLoss(ctx context.Context, sb *Sandbox, stopper svc.ImageMountLossStopper) {
	_ = retry.Do(func() error { return m.stopImageMountAttempt(ctx, sb, stopper) },
		retry.Context(ctx), retry.Attempts(0), retry.Delay(time.Second), retry.MaxDelay(30*time.Second),
		retry.DelayType(retry.BackOffDelay), retry.LastErrorOnly(true),
		retry.OnRetry(func(_ uint, err error) {
			logrus.WithError(err).Warnf("stop sandbox %s after Nydus root mount loss", sb.Metadata.ID)
		}))
}

func (m *Manager) stopImageMountAttempt(ctx context.Context, sb *Sandbox, stopper svc.ImageMountLossStopper) error {
	select {
	case m.imageStopSlots <- struct{}{}:
		defer func() { <-m.imageStopSlots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	id := sb.Metadata.ID
	unlock, err := m.statusLocks.Acquire(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	current := m.liveImageMountAttempt(sb)
	if current == nil {
		return nil
	}
	issuedAt := time.Now()
	issued, err := stopper.StopForImageMountLoss(ctx, id)
	if err != nil || !issued {
		return err
	}
	recordSignal := func(s Status) (Status, error) {
		if s.ImageMountStopIssuedAt.IsZero() {
			s.ImageMountStopIssuedAt = issuedAt
		}
		return s, nil
	}
	if err := current.Status.UpdateSync(recordSignal); err != nil {
		// Wait can persist the cause in its terminal checkpoint once
		// storage is available again.
		logrus.WithError(err).Warnf("checkpoint Nydus mount-loss stop for sandbox %s", id)
		return current.Status.Update(recordSignal)
	}
	return nil
}

func (m *Manager) SetExit(id string, exitCode int32, finishAt string, oomKilled bool) error {
	return m.setExit(context.Background(), id, nil, svc.Exit{ExitCode: int(exitCode)}, finishAt, oomKilled)
}

func (m *Manager) setExit(ctx context.Context, id string, owner *exitNotifier, exit svc.Exit, finishAt string, oomKilled bool) error {
	unlock, err := m.statusLocks.Acquire(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	n, _ := m.exitNotifiers.Get(id)
	sb, ok := m.sandboxes.Get(id)
	if !ok || sb.Status == nil || (owner != nil && n != owner) {
		return errord.ErrNotFound
	}
	if sb.Status.Get().hasExitResult() {
		return nil
	}
	if finishAt == "" || finishAt == "0" {
		finishAt = exitTimestamp(time.Time{})
	}
	err = sb.Status.UpdateSync(func(s Status) (Status, error) {
		s.Pid = -1
		s.ExitCode = int32(exit.ExitCode)
		s.OOMKilled = oomKilled
		// runc records the exit time before Wait reads its shim file. Keep an
		// earlier workload result even if the mount-loss worker ran first.
		// Only an exit consistent with the KILL can be attributed to the stop.
		issuedAt := s.ImageMountStopIssuedAt
		s.ImageMountLost = !oomKilled && !exit.ProcessExitedNormally && exit.ExitCode == 137 &&
			!issuedAt.IsZero() && !exit.ExitedAt.Before(issuedAt)
		s.ImageMountStopPending = false
		s.ImageMountStopIssuedAt = time.Time{}
		s.FinishedAt = finishAt
		s.ExitSource = exit.Source
		if s.ExitSource == "" {
			s.ExitSource = svc.ExitFromProcess
		}
		s.Unknown = false
		return s, nil
	})
	if err != nil {
		err = fmt.Errorf("persist exit for %s: %w: %w", id, errord.ErrUnavailable, err)
		if n != nil {
			n.publish(Status{}, err)
		}
		return err
	}
	if n != nil {
		n.publish(sb.Status.Get(), nil)
	}
	m.notifySandboxStopped(sb)
	return nil
}

// WaitForExit returns a persisted terminal record or an error explaining why
// it is unavailable. A waiter retains its original attempt across ID reuse.
func (m *Manager) WaitForExit(ctx context.Context, id string) (Status, error) {
	unlock, err := m.statusLocks.Acquire(ctx, id)
	if err != nil {
		return Status{}, err
	}
	sb, ok := m.sandboxes.Get(id)
	if !ok {
		unlock()
		return Status{}, errord.ErrNotFound
	}
	if sb.Status == nil {
		unlock()
		return Status{}, fmt.Errorf("status for %s: %w", id, errord.ErrUnavailable)
	}
	s := sb.Status.Get()
	n, _ := m.exitNotifiers.Get(id)
	unlock()
	if cause := s.legacyWaitErr; cause != nil {
		owner := sb.Metadata.RuntimeHandler
		if errors.Is(cause, errLegacyInventoryPending) {
			if pollErr := m.RuntimeHealthError(owner); pollErr != nil {
				cause = fmt.Errorf("%w: %w", cause, pollErr)
			}
		}
		return Status{}, fmt.Errorf("recover legacy exit for %s on %s: %w: %w", id, owner, errord.ErrUnavailable, cause)
	}
	if s.hasExitResult() {
		return s, nil
	}
	if n == nil {
		return Status{}, fmt.Errorf("exit monitor for %s: %w", id, errord.ErrUnavailable)
	}
	observation := n.observation()
	select {
	case <-observation.done:
		return deepCopyOf(observation.status), observation.err
	case <-ctx.Done():
		return Status{}, ctx.Err()
	case <-m.stopChan:
		return Status{}, errManagerStopped
	}
}
