// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/sirupsen/logrus"
)

type retireBatch struct {
	done chan struct{}
	err  error
}
type retirement struct {
	lease          Lease
	seq            uint64
	cleaned, clean bool
	attempt        *retireBatch
}

// The retiring record pins the path even if the cleaner finishes before
// the store. A later durable snapshot can finish an abandoned attempt.
func (c *CgroupManager) RecycleLease(id string, expected Lease) error {
	if !c.begin() {
		return errCgroupManagerStopped
	}
	defer c.opWG.Done()
	unlock, _ := c.leaseLocks.Acquire(context.Background(), id)
	c.mu.Lock()
	r := c.retiring[id]
	first := r == nil
	if first {
		active, ok := c.usingID.Get(id)
		if !ok || expected.OwnerID == "" || active != expected {
			c.mu.Unlock()
			unlock()
			return nil
		}
		if c.retireSeq == math.MaxUint64 {
			c.mu.Unlock()
			unlock()
			return fmt.Errorf("cgroup retirement sequence exhausted")
		}
		c.usingID.Remove(id)
		c.retireSeq++
		c.storeDirty.Store(true)
		if c.retiring == nil {
			c.retiring = make(map[string]*retirement)
		}
		r = &retirement{lease: expected, seq: c.retireSeq}
		c.retiring[id] = r
	} else if r.lease != expected {
		c.mu.Unlock()
		unlock()
		return nil
	} else if running := r.attempt; running != nil {
		c.mu.Unlock()
		unlock()
		<-running.done
		return running.err
	}
	attempt := &retireBatch{done: make(chan struct{})}
	r.attempt = attempt
	leader := c.batch == nil
	if leader {
		c.batch = &retireBatch{done: make(chan struct{})}
	}
	batch := c.batch
	c.mu.Unlock()
	unlock()

	start := time.Now()
	if leader {
		// All participants are registered operations until this batch finishes.
		c.opWG.Go(func() {
			time.Sleep(time.Millisecond)
			c.mu.Lock()
			c.batch = nil
			cut := c.retireSeq
			c.mu.Unlock()
			batch.err = c.commit(cut)
			close(batch.done)
		})
	}
	var clean bool
	if first {
		if err := c.cleanForReuse(id); err != nil {
			logrus.WithError(err).Warnf("clean cgroup %s failed, scheduling deletion", id)
		} else {
			clean = true
		}
	}
	cleaned := time.Now()
	<-batch.done
	wait := time.Since(cleaned)
	c.mu.Lock()
	if first {
		r.cleaned, r.clean = true, clean
	}
	r.attempt = nil
	if c.committed < r.seq {
		attempt.err = fmt.Errorf("retry cgroup retirement %s: %w", id, batch.err)
	}
	discard := c.settleLocked(id, r)
	c.mu.Unlock()
	if discard {
		c.enqueueGC(id, false, true)
	}
	close(attempt.done)
	logrus.WithFields(logrus.Fields{"sandbox_id": expected.OwnerID, "cgroup_clean_us": cleaned.Sub(start).Microseconds(), "cgroup_retire_wait_us": wait.Microseconds()}).Info("cgroup retirement")
	return attempt.err
}

// Deletion from retiring transfers exclusive responsibility for the path.
// A live attempt always settles itself, including when another write wins.
func (c *CgroupManager) settleLocked(id string, r *retirement) bool {
	if c.retiring[id] != r || !r.cleaned || r.attempt != nil || r.seq > c.committed {
		return false
	}
	delete(c.retiring, id)
	discard := c.returnLocked(id, r.clean)
	c.notifyLocked()
	return discard
}

func (c *CgroupManager) store() error { return c.commit(0) }

// Serialize snapshot and write, including periodic and explicit saves.
// C entries are absent from usingID until after the covering commit.
// Never acknowledge a retirement with a snapshot taken before its removal.
func (c *CgroupManager) commit(required uint64) error {
	c.storeMu.Lock()
	discards, err := c.writeSnapshot(required)
	c.storeMu.Unlock()
	for _, id := range discards {
		c.enqueueGC(id, false, true)
	}
	return err
}

func (c *CgroupManager) writeSnapshot(required uint64) ([]string, error) {
	c.mu.Lock()
	if required != 0 && c.committed >= required {
		c.mu.Unlock()
		return nil, nil
	}
	cut := c.retireSeq
	ids := c.activeLocked()
	c.mu.Unlock()
	data, err := json.Marshal(storedCgroupIDs{Items: ids, HighWaterSerial: c.nextLease.Load()})
	if err == nil {
		err = c.db.StoreRaw(config.CgroupBucket, data)
	}
	if err != nil {
		c.storeDirty.Store(true)
		return nil, fmt.Errorf("store cgroup using IDs: %w", err)
	}
	c.mu.Lock()
	c.committed = cut
	var discards []string
	for id, r := range c.retiring {
		if c.settleLocked(id, r) {
			discards = append(discards, id)
		}
	}
	c.mu.Unlock()
	return discards, nil
}
