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

package cgroupmanager

import (
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/sirupsen/logrus"
)

const (
	storeInterval    = 5 * time.Second
	gcInitialBackoff = 100 * time.Millisecond
	gcMaxBackoff     = 10 * time.Second
)

var errCgroupManagerStopped = errors.New("cgroup manager is stopped")

// Lease identifies one checkout. Serial zero is reserved for pre-upgrade
// bundles. A path-only pool snapshot never authorizes sandbox teardown.
type Lease struct {
	OwnerID string
	Serial  uint64
}

type PublishedLease struct {
	Path string
	Lease
}

type CgroupManager struct {
	// max bounds new reservations including pending physical deletions.
	max       int
	cacheSize int
	rootName  string
	pidsMax   int64
	memoryMax int64

	usingID    cmap.ConcurrentMap[string, Lease]
	leaseLocks keyedlock.Locks
	nextLease  atomic.Uint64
	idleID     *util.Queue[string]

	// cgroups indexes checked-out, retiring and cached children. Creation
	// reservations and pending deletions are tracked separately.
	cgroups   cmap.ConcurrentMap[string, struct{}]
	generator util.UniqueIDGenerator

	// mu linearizes admission, checkout, retirement and physical debt.
	// total = using + idle + creating + checking + len(retiring).
	// Never acquire leaseLocks or storeMu while holding mu.
	mu                                   sync.Mutex
	total, creating, checking, gcPending int
	workers, prewarm, low                int
	frozen                               bool
	waiters                              list.List
	activity                             uint64
	opWG                                 sync.WaitGroup
	retiring                             map[string]*retirement
	retireSeq, committed                 uint64
	batch                                *retireBatch
	gcStop                               chan struct{}
	gcErr                                error
	gcRollback                           map[string]bool
	backgroundOff                        atomic.Bool
	db                                   store.DbStore
	storeDirty                           atomic.Bool
	storeMu                              sync.Mutex

	gcQueue *util.Queue[string]
	gcWake  chan struct{}

	ops cgroupOps
	oom oomWatcher

	stopCh       chan struct{}
	stopped      atomic.Bool
	shutdownOnce sync.Once
	shutdownErr  error
	wg           sync.WaitGroup
}

type storedCgroupIDs struct {
	HighWaterSerial uint64
	Items           []string `json:"items"`
}

// CacheSizeLimit exposes the configured cache target for metrics reporting.
func (c *CgroupManager) CacheSizeLimit() int { return c.cacheSize }

// MemoryLimit returns the aggregate sandbox ceiling.
// A zero ceiling means automatic parent memory limiting is disabled.
func (c *CgroupManager) MemoryLimit() int64 {
	return c.memoryMax
}

func gcBackoff(attempt int) time.Duration {
	delay := gcInitialBackoff
	for i := 1; i < attempt && delay < gcMaxBackoff; i++ {
		delay *= 2
	}
	if delay > gcMaxBackoff {
		return gcMaxBackoff
	}
	return delay
}

func (c *CgroupManager) ShutDown() error {
	c.shutdownOnce.Do(func() {
		c.mu.Lock()
		c.stopped.Store(true)
		close(c.stopCh)
		c.mu.Unlock()
		c.opWG.Wait()
		// The periodic writer has exited. A final covering snapshot can
		// still enqueue abandoned retirements while GC and watches are live.
		c.shutdownErr = c.store()
		c.mu.Lock()
		for id, r := range c.retiring {
			c.shutdownErr = errors.Join(c.shutdownErr, fmt.Errorf("unresolved cgroup retirement %s (seq %d, committed %d)", id, r.seq, c.committed))
		}
		c.mu.Unlock()
		close(c.gcStop)
		c.wg.Wait()
		c.shutdownErr = errors.Join(c.shutdownErr, c.gcErr, c.oom.Close())
	})
	return c.shutdownErr
}

// SaveState preserves active leases without stopping the manager or releasing
// resources that may still be in use by an unfinished sandbox deletion.
func (c *CgroupManager) SaveState() error {
	if !c.begin() {
		return errCgroupManagerStopped
	}
	defer c.opWG.Done()
	if err := c.store(); err != nil {
		c.storeDirty.Store(true)
		return err
	}
	// Do not clear dirty: a concurrent allocation/recycle may need another flush.
	return nil
}

func (c *CgroupManager) Status() ([]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activeLocked(), c.idleID.List()
}

// IterCb visits shards synchronously. Keys would wait on channels under mu.
func (c *CgroupManager) activeLocked() []string {
	ids := make([]string, 0, c.usingID.Count())
	c.usingID.IterCb(func(id string, _ Lease) { ids = append(ids, id) })
	return ids
}

func (c *CgroupManager) cleanForReuse(name string) error {
	if err := c.ops.kill(name); err != nil {
		return fmt.Errorf("drain cgroup: %w", err)
	}
	if err := c.ops.reset(name); err != nil {
		return fmt.Errorf("reset managed controls: %w", err)
	}
	if err := c.oom.Reset(name); err != nil {
		return fmt.Errorf("reset OOM state: %w", err)
	}
	return nil
}

// Resolve the complete set before choosing a checkout. A higher serial
// cannot disambiguate any legacy claimant or a fork in the sequence.
// An empty Lease pins the child without granting teardown authority.
func resolveLeases(candidates []Lease) Lease {
	var latest Lease
	owners := make(map[uint64]string, len(candidates))
	for _, candidate := range candidates {
		if candidate.OwnerID == "" || (len(candidates) > 1 && candidate.Serial == 0) {
			return Lease{}
		}
		if owner, found := owners[candidate.Serial]; found && owner != candidate.OwnerID {
			return Lease{}
		}
		owners[candidate.Serial] = candidate.OwnerID
		if candidate.Serial >= latest.Serial {
			latest = candidate
		}
	}
	return latest
}

func NewCgroupManager(
	db store.DbStore,
	cfg config.ResourceConfig,
	max int,
	bundleLeases ...PublishedLease,
) (*CgroupManager, error) {
	if _, _, err := cfg.CgroupPool(max, true); err != nil {
		return nil, err
	}
	if cfg.PidsMax < 0 {
		return nil, fmt.Errorf("pids_max must be non-negative")
	}

	configuredRoot := cfg.CgroupRootName
	if configuredRoot == "" {
		configuredRoot = config.DefaultCgroupRoot
	}
	rootName, err := normalizeCgroupRoot(configuredRoot)
	if err != nil {
		return nil, err
	}
	if cfg.MemoryLimit.Enabled {
		if _, err := validateMemoryLimitRoot(rootName); err != nil {
			return nil, err
		}
	}

	ops, err := newCgroupOps()
	if err != nil {
		return nil, err
	}
	if cfg.MemoryLimit.Enabled {
		if _, ok := ops.(*cgroupV2); !ok {
			return nil, errors.New("memory_limit requires cgroup v2")
		}
	}
	if err := ops.prepareRoot(rootName, cfg.PidsMax); err != nil {
		return nil, err
	}
	memoryMax, err := configureRootMemoryLimit(
		ops, rootName, cfg.MemoryLimit, "/proc/meminfo", writeRootMemoryMax,
	)
	if err != nil {
		return nil, err
	}
	return recoverCgroupManager(db, cfg, max, rootName, memoryMax, ops, bundleLeases)
}

func recoverCgroupManager(db store.DbStore, cfg config.ResourceConfig, max int, rootName string, memoryMax int64, ops cgroupOps, bundleLeases []PublishedLease) (*CgroupManager, error) {
	workers, prewarm, err := cfg.CgroupPool(max, cgroupVersion(ops.mode()) == 2)
	if err != nil {
		return nil, err
	}
	if workers == 1 && cfg.CgroupCreateConcurrency > 1 && cgroupVersion(ops.mode()) == 1 {
		logrus.Warn("cgroup v1 uses serial creation")
	}
	oom, err := ops.newOOMWatcher()
	if err != nil {
		return nil, err
	}
	closeOOMOnError := true
	defer func() {
		if closeOOMOnError {
			_ = oom.Close()
		}
	}()

	logrus.Infof(
		"detected cgroup mode %s; using transparent cgroup v%d operations under %s",
		cgroupModeName(ops.mode()),
		cgroupVersion(ops.mode()),
		rootName,
	)

	idData, err := db.LoadRaw(config.CgroupBucket)
	if err != nil && !errord.IsNotFound(err) {
		return nil, err
	}
	var persisted storedCgroupIDs
	if idData != nil {
		if err = json.Unmarshal(idData, &persisted); err != nil {
			return nil, err
		}
		logrus.Infof("load cgroup using id num: %d", len(persisted.Items))
	}

	cgroups, err := loadAllCgroups(ops, rootName)
	if err != nil {
		return nil, err
	}
	if cgroups.Count() > 0 {
		logrus.Infof("load existing cgroup num: %d", cgroups.Count())
	}

	usingIDs := cmap.New[Lease]()
	recoveryDirty := false
	for _, id := range persisted.Items {
		if !belongsToRoot(id, rootName) || !cgroups.Has(id) {
			logrus.Warnf("drop stale persisted cgroup id %s during recovery", id)
			recoveryDirty = true
			continue
		}
		usingIDs.Set(id, Lease{})
	}
	// A daemon crash can leave the pool snapshot behind an acknowledged
	// Start. Its published OCI bundle already identifies the live lease.
	serial := persisted.HighWaterSerial
	candidates := make(map[string][]Lease)
	for _, published := range bundleLeases {
		if published.Serial > serial {
			serial = published.Serial
		}
		id := published.Path
		if belongsToRoot(id, rootName) && cgroups.Has(id) {
			candidates[id] = append(candidates[id], published.Lease)
		}
	}
	for id, leases := range candidates {
		if !usingIDs.Has(id) {
			recoveryDirty = true
		}
		active := resolveLeases(leases)
		if active.OwnerID == "" {
			logrus.Warnf("quarantine cgroup %s with ambiguous bundle ownership", id)
		}
		usingIDs.Set(id, active)
	}
	if serial == ^uint64(0) {
		return nil, errors.New("invalid cgroup lease sequence")
	}

	c := &CgroupManager{
		max:       max,
		cacheSize: cfg.CgroupCacheSize,
		rootName:  rootName,
		pidsMax:   cfg.PidsMax,
		memoryMax: memoryMax,
		usingID:   usingIDs,
		idleID:    util.New(""),
		cgroups:   cgroups,
		generator: util.NewFixedLengthIDGenerator(12, cgroups.Keys(), util.PrefixID(filepath.Join("/", rootName)+"/")),
		workers:   workers, prewarm: prewarm, low: cfg.CgroupRefillLowWatermark, gcStop: make(chan struct{}),
		db:      db,
		gcQueue: util.New(""),
		gcWake:  make(chan struct{}, 1),
		ops:     ops,
		oom:     oom,
		stopCh:  make(chan struct{}),
	}

	c.nextLease.Store(serial)
	// Persist the largest observed serial before an unpublished bundle can be
	// recycled. An empty owner grants no authority to signal any process.
	if serial > persisted.HighWaterSerial {
		if err := c.store(); err != nil {
			return nil, err
		}
	}
	for id, active := range usingIDs.Items() {
		if active.OwnerID != "" || len(candidates[id]) > 1 {
			continue
		}
		if err := ops.verifyEmpty(id); err != nil {
			continue
		}
		usingIDs.Remove(id)
		recoveryDirty = true
	}
	for _, lease := range bundleLeases {
		c.generator.Reserve(lease.Path)
	}
	c.total = cgroups.Count()
	// Inventory before mutation. An unclaimed but populated child may
	// belong to a Start interrupted before metadata publication.
	for id := range cgroups.Items() {
		if lease, claimed := usingIDs.Get(id); claimed {
			if v1, ok := ops.(interface{ verifyHierarchy(string) error }); ok && lease.OwnerID != "" {
				if err := v1.verifyHierarchy(id); err != nil {
					usingIDs.Set(id, Lease{})
					logrus.WithError(err).Warnf("quarantine incomplete cgroup %s", id)
				}
			}
			continue
		}
		if err := ops.verifyEmpty(id); err != nil {
			usingIDs.Set(id, Lease{})
			recoveryDirty = true
			logrus.WithError(err).Warnf("quarantine unclaimed cgroup %s", id)
		}
	}
	usingCount := usingIDs.Count()
	for id := range cgroups.Items() {
		active, inUse := usingIDs.Get(id)
		if inUse && active.OwnerID == "" {
			continue
		}
		if !inUse && (c.idleID.Length() >= c.high() || usingCount+c.idleID.Length() >= max) {
			c.discardLocked(id)
			c.enqueueGC(id, true, false)
			continue
		}
		if err := ops.setPidsLimit(id, cfg.PidsMax); err != nil {
			return nil, fmt.Errorf("restore pids limit for %s: %w", id, err)
		}
		if err := oom.Add(id); err != nil {
			return nil, fmt.Errorf("restore OOM watcher for %s: %w", id, err)
		}
		if !inUse {
			if err := ops.reset(id); err != nil {
				c.discardLocked(id)
				c.enqueueGC(id, true, true)
				continue
			}
			c.idleID.Push(id)
		}
	}
	if recoveryDirty {
		if err := c.store(); err != nil {
			return nil, err
		}
	}
	logrus.Infof("cgroup pool limit=%d cache=%d prewarm=%d refill=%d workers=%d existing=%d", max, c.high(), prewarm, c.low, workers, cgroups.Count())
	c.opWG.Add(2)
	c.wg.Add(1)
	go c.fill()
	go c.gc()
	go c.keepStoring()
	closeOOMOnError = false
	return c, nil
}

func (c *CgroupManager) keepStoring() {
	defer c.opWG.Done()
	ticker := time.NewTicker(storeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			if !c.storeDirty.Swap(false) {
				continue
			}
			if err := c.store(); err != nil {
				c.storeDirty.Store(true)
				logrus.Warnf("store cgroup using IDs failed: %v", err)
			}
		}
	}
}

func loadAllCgroups(
	ops cgroupOps,
	rootName string,
) (cmap.ConcurrentMap[string, struct{}], error) {
	groupDirs, err := ops.list(rootName)
	if err != nil {
		return cmap.New[struct{}](), err
	}
	cgroups := cmap.New[struct{}]()
	for _, name := range groupDirs {
		if belongsToRoot(name, rootName) {
			cgroups.Set(name, struct{}{})
		}
	}
	return cgroups, nil
}

func (c *CgroupManager) removeCgroupFromSystem(name string, rollback bool) error {
	if !belongsToRoot(name, c.rootName) {
		return fmt.Errorf(
			"refusing to remove cgroup %s outside owned root %s",
			name,
			c.rootName,
		)
	}
	if rollback {
		return c.ops.rollback(name)
	}
	return c.ops.delete(name)
}
