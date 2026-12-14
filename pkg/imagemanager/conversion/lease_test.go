// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	coordination "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	typed "k8s.io/client-go/kubernetes/typed/coordination/v1"
)

// The API server enforces both create-if-absent and resource-version CAS.
// Model those semantics for a single lease without a real API server.
type leaseStore struct {
	typed.LeaseInterface
	mu                 sync.Mutex
	item               *coordination.Lease
	version            int
	denyGet, denyWrite bool
}

func (s *leaseStore) Get(ctx context.Context, name string, _ metav1.GetOptions) (*coordination.Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.denyGet {
		return nil, apierrors.NewForbidden(coordination.Resource("leases"), name, errors.New("server response"))
	}
	if s.item == nil {
		return nil, apierrors.NewNotFound(coordination.Resource("leases"), name)
	}
	return s.item.DeepCopy(), nil
}

func (s *leaseStore) Create(ctx context.Context, l *coordination.Lease, _ metav1.CreateOptions) (*coordination.Lease, error) {
	return s.write(l, true)
}

func (s *leaseStore) Update(ctx context.Context, l *coordination.Lease, _ metav1.UpdateOptions) (*coordination.Lease, error) {
	return s.write(l, false)
}

func (s *leaseStore) write(l *coordination.Lease, create bool) (*coordination.Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.denyWrite {
		return nil, apierrors.NewForbidden(coordination.Resource("leases"), l.Name, errors.New("server response"))
	}
	if create && s.item != nil {
		return nil, apierrors.NewAlreadyExists(coordination.Resource("leases"), l.Name)
	}
	if !create && (s.item == nil || l.ResourceVersion != s.item.ResourceVersion) {
		return nil, apierrors.NewConflict(coordination.Resource("leases"), l.Name, errors.New("stale version"))
	}
	s.version++
	s.item = l.DeepCopy()
	s.item.ResourceVersion = strconv.Itoa(s.version)
	return s.item.DeepCopy(), nil
}

const leaseTestTarget = "registry.example/team/python:v1"

func TestLeaseGateConcurrentClaimAndExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	store := &leaseStore{}
	race := func() {
		var wg sync.WaitGroup
		var winners atomic.Int32
		start := make(chan struct{})
		for range 100 {
			wg.Go(func() {
				gate := leaseGate{leases: store, now: func() time.Time { return now }}
				<-start
				claim, err := gate.claim(t.Context(), leaseTestTarget)
				if err != nil {
					t.Errorf("claim: %v", err)
				}
				if claim != nil {
					winners.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()
		require.EqualValues(t, 1, winners.Load())
	}
	race()
	require.Equal(t, 1, store.version)
	require.Regexp(t, "^sandboxd-nydus-[0-9a-f]{3}$", store.item.Name)
	gate := leaseGate{leases: store, now: func() time.Time { return now }}
	now = now.Add(59 * time.Second)
	claim, err := gate.claim(t.Context(), leaseTestTarget)
	require.NoError(t, err)
	require.Nil(t, claim)
	now = now.Add(time.Second)
	race()
	require.Equal(t, 2, store.version)
}

func TestLeaseGateDoesNotBypassDeniedOrForeignLease(t *testing.T) {
	now := time.Unix(1700000000, 0)
	store := &leaseStore{}
	gate := leaseGate{leases: store, now: func() time.Time { return now }}
	denied := func() {
		claim, err := gate.claim(t.Context(), leaseTestTarget)
		require.Nil(t, claim)
		require.EqualError(t, err, "conversion lease access denied")
	}
	store.denyGet = true
	denied()
	store.denyGet = false
	store.denyWrite = true
	denied()
	store.denyWrite = false
	claim, err := gate.claim(t.Context(), leaseTestTarget)
	require.NoError(t, err)
	require.NotNil(t, claim)
	now = now.Add(time.Minute)
	store.denyWrite = true
	denied()
	store.denyWrite = false
	saved := store.item.DeepCopy()
	for _, mutate := range []func(*coordination.Lease){
		func(l *coordination.Lease) { l.Labels = nil },
		func(l *coordination.Lease) { l.ResourceVersion = "" },
		func(l *coordination.Lease) { l.Spec.RenewTime = nil },
		func(l *coordination.Lease) { l.Spec.LeaseDurationSeconds = nil },
		func(l *coordination.Lease) { l.Spec.HolderIdentity = nil },
	} {
		store.item = saved.DeepCopy()
		mutate(store.item)
		claim, err = gate.claim(t.Context(), leaseTestTarget)
		require.Error(t, err)
		require.Nil(t, claim)
		require.Equal(t, 1, store.version)
	}
}

func TestLeaseGateOptIn(t *testing.T) {
	gate, err := newLeaseGate("")
	require.NoError(t, err)
	require.Nil(t, gate)
	claim, err := gate.claim(t.Context(), leaseTestTarget)
	require.NoError(t, err)
	require.Nil(t, claim)
	_, err = newLeaseGate("../bad")
	require.Error(t, err)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	_, err = newLeaseGate("akernel")
	require.Error(t, err)
}

func TestLeaseGateSharedBackoffAndExpiry(t *testing.T) {
	epoch := time.Unix(1700000000, 0)
	now := epoch
	store := &leaseStore{}
	gate := leaseGate{leases: store, now: func() time.Time { return now }}
	reserve := func(minute int, stage string, last buildTask, want time.Duration, exhausted bool) {
		t.Helper()
		now = epoch.Add(time.Duration(minute) * time.Minute)
		lease, err := gate.claim(t.Context(), leaseTestTarget)
		require.NoError(t, err)
		require.NotNil(t, lease)
		delay, finished, err := gate.reserve(t.Context(), lease, stage, last)
		require.NoError(t, err)
		require.Equal(t, want, delay)
		require.Equal(t, exhausted, finished)
	}
	reserve(0, "stage-a", buildTask{}, 0, false)
	reserve(1, "stage-a", buildTask{}, 0, false)
	reserve(2, "stage-a", buildTask{}, 0, false)
	// This task fails after execution. Another worker seeing the same
	// failure must leave its original retry deadline in place.
	failure := buildTask{Status: "failed", ID: "task-3"}
	reserve(5, "stage-a", failure, 2*time.Minute, false)
	reserve(6, "stage-a", failure, time.Minute, false)
	reserve(7, "stage-a", failure, 0, false)
	reserve(11, "stage-a", failure, 0, false)
	reserve(19, "stage-a", failure, 0, false)
	reserve(20, "stage-a", failure, 40*time.Minute, true)
	reserve(21, "stage-b", buildTask{}, 0, false) // a new digest is independent
	reserve(22, "stage-a", failure, 38*time.Minute, true)
	reserve(60, "stage-a", failure, 0, false)
	reserve(121, "stage-a", buildTask{}, 0, false)
	require.NotContains(t, store.item.Annotations[attemptsAnnotation], "stage-b")
}

func TestLeaseGateFencesStaleAndMalformedReservations(t *testing.T) {
	now := time.Unix(1700000000, 0)
	store := &leaseStore{}
	gate := leaseGate{leases: store, now: func() time.Time { return now }}
	lease, err := gate.claim(t.Context(), leaseTestTarget)
	require.NoError(t, err)
	stale := lease.DeepCopy()
	_, _, err = gate.reserve(t.Context(), lease, "stage", buildTask{})
	require.NoError(t, err)
	_, _, err = gate.reserve(t.Context(), stale, "other-stage", buildTask{})
	require.Error(t, err)
	require.NotContains(t, store.item.Annotations[attemptsAnnotation], "other-stage")
	now = now.Add(time.Minute)
	_, _, err = gate.reserve(t.Context(), store.item.DeepCopy(), "other-stage", buildTask{})
	require.Error(t, err)
	for _, raw := range []string{"null", "invalid", `{"stage":{"issued":[2,1]}}`} {
		store.item.Annotations[attemptsAnnotation] = raw
		lease, err = gate.claim(t.Context(), leaseTestTarget)
		require.NoError(t, err)
		_, _, err = gate.reserve(t.Context(), lease, "stage", buildTask{})
		require.Error(t, err)
		now = now.Add(time.Minute)
	}
}
