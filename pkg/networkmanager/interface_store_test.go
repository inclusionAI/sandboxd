// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkmanager

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"

	"github.com/stretchr/testify/require"
)

type gatedLeaseStore struct {
	store.DbStore
	entered chan []byte
	proceed chan error
}

func (s *gatedLeaseStore) StoreRaw(key string, data []byte) error {
	s.entered <- append([]byte(nil), data...)
	if err := <-s.proceed; err != nil {
		return err
	}
	return s.DbStore.StoreRaw(key, data)
}

func TestLeaseStoreDoesNotAcknowledgeLaterMutationWithEarlierCommit(t *testing.T) {
	db := &gatedLeaseStore{DbStore: store.NewStoreImp(filepath.Join(t.TempDir(), "leases.db")),
		entered: make(chan []byte, 2), proceed: make(chan error, 2)}
	m := &InterfaceManager{db: db}
	m.usingInterfaces.add("first")
	first := make(chan error, 1)
	go func() { first <- m.store() }()
	var snapshot storedInterfaceIDs
	require.NoError(t, json.Unmarshal(<-db.entered, &snapshot))
	require.Equal(t, []string{"first"}, snapshot.Items)
	m.usingInterfaces.add("later")
	later := make(chan error, 1)
	go func() { later <- m.store() }()
	require.Eventually(t, func() bool { return pendingCount(m) == 1 }, time.Second, time.Millisecond)
	db.proceed <- nil
	require.NoError(t, <-first)
	require.NoError(t, json.Unmarshal(<-db.entered, &snapshot))
	require.ElementsMatch(t, []string{"first", "later"}, snapshot.Items)
	select {
	case err := <-later:
		t.Fatalf("later mutation acknowledged before its commit: %v", err)
	default:
	}
	db.proceed <- nil
	require.NoError(t, <-later)
	stored, err := db.LoadRaw(config.BridgeIpBucket)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(stored, &snapshot))
	require.ElementsMatch(t, []string{"first", "later"}, snapshot.Items)
}

func TestLeaseStoreCoalescesConcurrentDurabilityBarriers(t *testing.T) {
	db := &gatedLeaseStore{DbStore: store.NewStoreImp(filepath.Join(t.TempDir(), "leases.db")),
		entered: make(chan []byte, 2), proceed: make(chan error, 2)}
	m := &InterfaceManager{db: db}
	m.usingInterfaces.add("first")
	first := make(chan error, 1)
	go func() { first <- m.store() }()
	<-db.entered
	const followers = 32
	var wg sync.WaitGroup
	errors := make(chan error, followers)
	for i := 0; i < followers; i++ {
		wg.Go(func() { errors <- m.store() })
	}
	require.Eventually(t, func() bool { return pendingCount(m) == followers }, time.Second, time.Millisecond)
	db.proceed <- nil
	require.NoError(t, <-first)
	<-db.entered
	select {
	case err := <-errors:
		t.Fatalf("uncommitted barrier returned: %v", err)
	default:
	}
	db.proceed <- nil
	wg.Wait()
	for i := 0; i < followers; i++ {
		require.NoError(t, <-errors)
	}
	select {
	case <-db.entered:
		t.Fatal("covered barriers performed a redundant commit")
	default:
	}
}

func TestLeaseStoreFailureDoesNotCoverWaitingBarrier(t *testing.T) {
	db := &gatedLeaseStore{DbStore: store.NewStoreImp(filepath.Join(t.TempDir(), "leases.db")),
		entered: make(chan []byte, 2), proceed: make(chan error, 2)}
	m := &InterfaceManager{db: db}
	m.usingInterfaces.add("retained")
	require.NoError(t, db.DbStore.StoreRaw(config.BridgeIpBucket, []byte(`{"items":["retained"]}`)))
	first := make(chan error, 1)
	go func() { first <- m.store() }()
	<-db.entered
	later := make(chan error, 1)
	go func() { later <- m.store() }()
	require.Eventually(t, func() bool { return pendingCount(m) == 1 }, time.Second, time.Millisecond)
	db.proceed <- errors.New("injected commit failure")
	require.ErrorContains(t, <-first, "injected commit failure")
	<-db.entered
	select {
	case err := <-later:
		t.Fatalf("failed commit covered a waiting barrier: %v", err)
	default:
	}
	db.proceed <- nil
	require.NoError(t, <-later)
}

func pendingCount(m *InterfaceManager) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil {
		return 0
	}
	return len(m.pending.tickets)
}

func TestLeaseStoreMixedCut(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			db := &gatedLeaseStore{DbStore: newEphemeralFixture(t).db, entered: make(chan []byte, 3), proceed: make(chan error, 3)}
			m := &InterfaceManager{db: db}
			var initial, want, retiring []string
			var tickets []leaseTicket
			for i := range 8 {
				old, newKey, kept := fmt.Sprint("old", i), fmt.Sprint("new", i), fmt.Sprint("kept", i)
				initial = append(initial, old, kept)
				want = append(want, newKey, kept)
				retiring = append(retiring, kept)
				tickets = append(tickets, leaseTicket{op: addLease, key: newKey}, leaseTicket{op: dropLease, key: old}, leaseTicket{key: kept}, leaseTicket{})
			}
			m.restoreLeases(storedInterfaceIDs{Items: initial})
			done := make(chan error, 32)
			go func() { done <- m.store() }()
			<-db.entered
			for _, ticket := range tickets {
				go func() { done <- m.commit(ticket) }()
			}
			require.Eventually(t, func() bool { return pendingCount(m) == 32 }, time.Second, time.Millisecond)
			db.proceed <- nil
			require.NoError(t, <-done)
			var candidate storedInterfaceIDs
			require.NoError(t, json.Unmarshal(<-db.entered, &candidate))
			require.ElementsMatch(t, want, candidate.Items)
			require.ElementsMatch(t, retiring, candidate.Retiring)
			require.ElementsMatch(t, initial, m.usingInterfaces.snapshot())
			require.ElementsMatch(t, initial, readLeaseSnapshot(t, db).Items)
			var injected error
			if fail {
				injected = errors.New("batch failed")
			}
			db.proceed <- injected
			for range tickets {
				require.ErrorIs(t, <-done, injected)
			}
			require.Empty(t, db.entered)
			if fail {
				want = initial
				retiring = nil
			}
			require.ElementsMatch(t, want, m.usingInterfaces.snapshot())
			persisted := readLeaseSnapshot(t, db)
			require.ElementsMatch(t, want, persisted.Items)
			require.ElementsMatch(t, retiring, persisted.Retiring)
		})
	}
}

type ambiguousStore struct {
	store.DbStore
	unreadable bool
	writes     int
}

func (s *ambiguousStore) StoreRaw(key string, data []byte) error {
	s.writes++
	if !s.unreadable {
		if err := s.DbStore.StoreRaw(key, data); err != nil {
			return err
		}
	}
	return errors.New("lost acknowledgement")
}

func (s *ambiguousStore) LoadRaw(key string) ([]byte, error) {
	if s.unreadable {
		return nil, errors.New("failed readback")
	}
	return s.DbStore.LoadRaw(key)
}

func TestLeaseStoreUncertainFreezesManager(t *testing.T) {
	for _, unreadable := range []bool{true, false} {
		db := &ambiguousStore{DbStore: newEphemeralFixture(t).db, unreadable: unreadable}
		f := newTapRecoveryFixture(t, convergedTap(t, 13))
		m := f.manager
		m.db, m.total = db, 1
		m.interfaces.Push(idleResource(activeLeaseWithIfindex(t, 13)))
		key, err := m.AllocateFor("sbox-unknown")
		require.Empty(t, key)
		require.ErrorIs(t, err, errord.ErrUnavailable)
		require.Zero(t, m.usingInterfaces.count())
		require.Zero(t, m.interfaces.Length())
		require.Zero(t, f.linkOps.setDownCount)
		require.ErrorIs(t, m.store(), errord.ErrUnavailable)
		_, err = m.Allocate()
		require.ErrorIs(t, err, errord.ErrUnavailable)
		require.ErrorIs(t, m.ShutDown(), errord.ErrUnavailable)
		require.Equal(t, 1, db.writes)
		require.Nil(t, f.linkOps.deleted)
	}
}

func TestClosePreservingWaitsForWriter(t *testing.T) {
	f := newTapRecoveryFixture(t, convergedTap(t, 13))
	m := f.manager
	db := &gatedLeaseStore{DbStore: newEphemeralFixture(t).db, entered: make(chan []byte), proceed: make(chan error)}
	m.db = db
	m.interfaces.Push(idleResource(activeLeaseWithIfindex(t, 13)))
	handoff := make(chan string)
	go func() { key, _ := m.Allocate(); handoff <- key }()
	<-db.entered
	done := make(chan error, 1)
	go func() { done <- m.ClosePreserving() }()
	require.Eventually(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.closed }, time.Second, time.Millisecond)
	require.Empty(t, done)
	db.proceed <- nil
	key := <-handoff
	require.NotEmpty(t, key)
	<-db.entered
	db.proceed <- nil
	require.NoError(t, <-done)
	require.NoError(t, m.ShutDown())
	require.ErrorIs(t, m.Release(key), errord.ErrUnavailable)
	require.Equal(t, []string{key}, readLeaseSnapshot(t, db).Items)
	require.True(t, m.usingInterfaces.has(key))
	require.Nil(t, f.linkOps.deleted)
}

func TestClosePreservingUnresolvedRetirement(t *testing.T) {
	f, key := prepareTAPDiscard(t, newEphemeralFixture(t).db)
	f.linkOps.deleteErr = errors.New("busy")
	require.Error(t, f.manager.Discard(key))
	f.linkOps.deleted = nil
	require.Error(t, f.manager.ShutDown())
	require.Nil(t, f.linkOps.deleted)
	state := readLeaseSnapshot(t, f.manager.db)
	require.Equal(t, []string{key}, state.Items)
	require.Equal(t, state.Items, state.Retiring)
}
