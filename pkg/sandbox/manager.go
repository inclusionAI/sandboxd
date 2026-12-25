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

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"github.com/inclusionAI/sandboxd/internal/metrics"
	"github.com/inclusionAI/sandboxd/internal/util"
	cmap "github.com/orcaman/concurrent-map/v2"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"

	"github.com/golang/protobuf/proto"
	spec "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/sirupsen/logrus"
)

type Manager struct {
	// sandbox root directory
	root string
	// recyclePath receives incomplete on-disk sandbox directories. Housekeeping
	// removes them after recovery no longer needs their contents.
	recyclePath string

	sandboxes cmap.ConcurrentMap[string, *Sandbox]
	// serviceHandler maps a configured runtime name to its runsc or Kata
	// implementation. Handlers are loaded before Manager is constructed.
	serviceHandler cmap.ConcurrentMap[string, svc.Handler]

	// cgroupMgr observes OOM and terminates the failed lease's tasks. The
	// server owns resource allocation/release and manager shutdown.
	cgroupMgr *cgroupmanager.CgroupManager

	monitorStopChan cmap.ConcurrentMap[string, chan struct{}]
	imageStopSlots  chan struct{}

	// Each notifier belongs to one attempt, including across metadata updates.
	exitNotifiers cmap.ConcurrentMap[string, *exitNotifier]
	// Serialize status writes and removal of the same sandbox directory.
	statusLocks keyedlock.Locks
	// Explicit restart requests are processed by the manager loop.
	syncEventChan chan Event
	// check id is valid
	idGenerator util.UniqueIDGenerator

	// lifecycleMu linearizes monitor publication with shutdown. Once stopped
	// is set, no new monitor or exit notifier may be registered.
	lifecycleMu sync.Mutex
	stopped     bool
	stopChan    chan struct{}

	healthChan chan bool

	// maxSandboxNum is the admission ceiling on concurrent sandboxes. It is the
	// converged MaxSandboxLimit shared with the cgroup and interface pools
	// (1 sandbox = 1 cgroup + 1 interface), derived from max_instance_num.
	maxSandboxNum int

	// OnSandboxStopped records terminal metrics before metadata is removed.
	// Use SetSandboxStoppedCallback to install it on a live manager.
	OnSandboxStopped func(MetricsTarget)

	// isHousekeepingRunning prevents overlapping runtime/disk reconciliation
	// passes when one pass lasts longer than the periodic interval.
	isHousekeepingRunning atomic.Bool

	// Runtime poll failures are local to that backend, not process health.
	runtimePollErrors    sync.Map    // runtime name -> error
	runtimePollBusy      sync.Map    // runtime name -> *atomic.Bool
	maintenancePollBusy  sync.Map    // independent read-only inventory per runtime
	runtimeReconcilers   sync.Map    // runtime name -> func(context.Context, []*svc.State) error
	runscRecoveryPending atomic.Bool // startup cleanup stays closed until a complete retry
}

func NewManager(
	root string,
	handlers cmap.ConcurrentMap[string, svc.Handler],
	healthChan chan bool,
	cgroupMgr *cgroupmanager.CgroupManager,
	maxSandboxNum int,
) (*Manager, error) {
	// prepare recycle bin
	if err := util.Os().MkdirAll(filepath.Join(root, config.RecycleBin), 0755); err != nil {
		return nil, err
	}

	if maxSandboxNum <= 0 {
		maxSandboxNum = config.DefaultMaxSandboxNum
	}

	m := &Manager{
		// Legacy on-disk directory name; retained for state-recovery compatibility.
		root:            filepath.Join(root, "containers"),
		recyclePath:     filepath.Join(root, config.RecycleBin),
		sandboxes:       cmap.New[*Sandbox](),
		serviceHandler:  handlers,
		monitorStopChan: cmap.New[chan struct{}](),
		imageStopSlots:  make(chan struct{}, 4),
		exitNotifiers:   cmap.New[*exitNotifier](),
		cgroupMgr:       cgroupMgr,
		idGenerator:     util.NewUUIDGenerator(config.SandboxPrefix, nil),
		syncEventChan:   make(chan Event, 4096),
		stopChan:        make(chan struct{}),
		healthChan:      healthChan,
		maxSandboxNum:   maxSandboxNum,
	}

	if err := m.loadSandboxes(); err != nil {
		return nil, err
	}
	m.recoverRuntimeStates()
	for sandboxID := range m.sandboxes.Items() {
		m.idGenerator.Reserve(sandboxID)
	}

	// Start monitors for recovered sandboxes immediately (don't wait for housekeeping).
	for item := range m.sandboxes.IterBuffered() {
		if item.Val != nil && item.Val.Metadata != nil {
			m.startMonitorGoroutine(item.Val.Metadata, make(chan struct{}))
		}
	}
	if count := m.sandboxes.Count(); count > 0 {
		logrus.Infof("recovered %d sandboxes from disk, monitors started", count)
	}

	return m, nil
}

func (m *Manager) Start() {
	m.loop()
}

func (m *Manager) Stop() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.stopped {
		return
	}
	m.stopped = true
	close(m.stopChan)

	// Stop monitors synchronously while holding lifecycleMu. A concurrent
	// startMonitorGoroutine either publishes before this sweep or observes
	// stopped and returns without publishing.
	for item := range m.monitorStopChan.IterBuffered() {
		m.stopMonitor(item.Key)
	}

	// Wake up any pending WaitForExit callers so they don't block past
	// shutdown. lifecycleMu prevents new notifiers after this sweep.
	for item := range m.exitNotifiers.IterBuffered() {
		item.Val.publish(Status{}, errManagerStopped)
	}
}

// loop receive sandbox event from runtime handler or runtime lifecycle.
func (m *Manager) loop() {
	housekeepingTicker := time.NewTicker(35 * time.Second)
	defer housekeepingTicker.Stop()

	for {
		select {
		case <-housekeepingTicker.C:
			go m.housekeeping()
		case <-m.stopChan:
			logrus.Infof("sandbox manager start to stop")
			return
		case event := <-m.syncEventChan:
			m.syncEvent(event)
		}
	}
}

func (m *Manager) syncEvent(event Event) {
	logrus.Infof("handle sandbox event: %+v", event)
	switch event.Type {
	// we need to start monitor here.
	case EventTypeCreate:
		m.startMonitorGoroutine(event.MetaData, make(chan struct{}))
	case EventTypeDelete:
		m.lifecycleMu.Lock()
		m.retireMonitor(event.SandboxID)
		m.lifecycleMu.Unlock()
	case EventTypeExit:
		if err := m.SetExit(event.SandboxID, event.ExitCode, exitTimestamp(event.ExitedAt), event.OOMKilled); err != nil {
			logrus.Errorf("set sandbox %s exit failed: %v", event.SandboxID, err)
		}
	case EventTypeStart:
		sb, ok := m.sandboxes.Get(event.SandboxID)
		if !ok {
			logrus.Warnf("sandbox %s is not ready to restart, try later", event.SandboxID)
			return
		}

		m.startMonitorGoroutine(sb.Metadata, make(chan struct{}))
	}
}

// StoreMetadata persists and publishes a sandbox under the status lock.
func (m *Manager) StoreMetadata(id string, data *runtime.SandboxMetadata) error {
	unlock, _ := m.statusLocks.Acquire(context.Background(), id)
	defer unlock()
	if err := m.persistMetadata(id, data); err != nil {
		return err
	}
	return m.trackPersistedSandbox(id)
}

// PersistMetadata writes recovery metadata without publishing an in-flight Start.
func (m *Manager) PersistMetadata(id string, data *runtime.SandboxMetadata) error {
	unlock, _ := m.statusLocks.Acquire(context.Background(), id)
	defer unlock()
	return m.persistMetadata(id, data)
}

// The caller holds the sandbox's status lock.
func (m *Manager) persistMetadata(id string, data *runtime.SandboxMetadata) error {
	if data == nil || data.ID != id {
		return fmt.Errorf("sandbox metadata ID does not match %q", id)
	}
	sandboxRoot, err := util.JoinWithinRoot(m.root, id)
	if err != nil {
		return fmt.Errorf("resolve sandbox %q root: %w", id, err)
	}
	if _, err := os.Stat(sandboxRoot); os.IsNotExist(err) {
		if err := os.MkdirAll(sandboxRoot, 0755); err != nil {
			return fmt.Errorf("create sandbox root %s: %w", sandboxRoot, err)
		}
	}
	dataFile := filepath.Join(sandboxRoot, config.SandboxMetaFile)
	bytes, err := proto.Marshal(data)
	if err != nil {
		return fmt.Errorf("marshal sandbox metadata %s: %w", data.ID, err)
	}
	if err := util.AtomicWriteFile(dataFile, bytes, 0600); err != nil {
		return fmt.Errorf("save sandbox metadata %s: %w", data.ID, err)
	}
	return nil
}

// TrackPersistedSandbox makes persisted recovery state available to Delete.
func (m *Manager) TrackPersistedSandbox(id string) error {
	unlock, _ := m.statusLocks.Acquire(context.Background(), id)
	defer unlock()
	return m.trackPersistedSandbox(id)
}

// The caller holds the sandbox's status lock.
func (m *Manager) trackPersistedSandbox(id string) error {
	sandboxRoot, err := util.JoinWithinRoot(m.root, id)
	if err != nil {
		return err
	}
	stored, err := m.loadSandbox(sandboxRoot)
	if err != nil {
		return fmt.Errorf("load stored sandbox metadata %s: %w", id, err)
	}
	if existing, ok := m.sandboxes.Get(id); ok {
		stored.Status, stored.oomEvent = existing.Status, existing.oomEvent
		stored.imageMountLoss = existing.imageMountLoss
	} else {
		m.bindOOM(stored)
	}
	m.sandboxes.Set(id, stored)
	return nil
}

func (m *Manager) housekeeping() {
	// Avoid reentry
	isRunning := m.isHousekeepingRunning.Swap(true)
	if isRunning {
		return
	}
	defer m.isHousekeepingRunning.Store(false)

	logrus.Debugf("start housekeeping: %d sandboxes", m.sandboxes.Count())
	pollStarted := time.Now()
	cstates, polled := m.collectRuntimeStates(10 * time.Second)
	pollCost := time.Since(pollStarted)
	// Process readiness reflects the outcome of local reconciliation. A slow
	// successful write must not close admission after the write has completed.
	// Runtime poll failures close only the affected handler's admission.
	start := time.Now()
	ready := true
	defer func() {
		spent := time.Since(start)
		logrus.Debugf("housekeeping phases: runtime_poll=%s local=%s", pollCost, spent)
		if spent >= config.HouseKeepingMaxCostTime {
			logrus.Warnf("housekeeping local reconciliation cost %v which is too long", spent)
		}
		m.healthChan <- ready
	}()

	for id, sb := range m.sandboxes.Items() {
		if sb == nil {
			m.sandboxes.Remove(id)
			continue
		}
		if sb.Metadata == nil {
			continue
		}
		owner := sb.Metadata.RuntimeHandler
		if !polled[owner] {
			// An unsuccessful list supplies no evidence. A previously observed
			// running sandbox can still retry its outstanding checkpoint.
			legacy, ok := sb.Status.(*legacyExitStatus)
			if !ok || !legacy.needsCheckpoint() {
				continue
			}
		}

		// check root
		if _, err := os.Stat(sb.PATH); err != nil {
			if os.IsNotExist(err) {
				// The monitor may hold an exit awaiting persistence. Only
				// removal of the tracked attempt retires that observation.
				logrus.Warnf("sandbox %s root %s is missing", id, sb.PATH)
			} else {
				ready = false
				logrus.WithError(err).Errorf("stat sandbox %s root %s failed", id, sb.PATH)
			}
			continue
		}

		if err := m.reconcileStatus(id, sb, cstates[runtimeSandboxKey{owner, id}], polled[owner]); err != nil {
			ready = false
			logrus.Errorf("update sandbox %s status failed: %v", id, err)
		}
	}

	// 3. Clean recycled paths
	dir, err := os.ReadDir(m.recyclePath)
	if err == nil {
		for _, d := range dir {
			if err := os.RemoveAll(filepath.Join(m.recyclePath, d.Name())); err != nil {
				ready = false
				logrus.WithError(err).Errorf("remove recycled sandbox %s failed", d.Name())
			}
		}
	} else if !os.IsNotExist(err) {
		ready = false
		logrus.WithError(err).Error("read recycled sandboxes failed")
	}

	// 4. Complement monitoring (double check strategy)
	for item := range m.sandboxes.IterBuffered() {
		m.startMonitorGoroutine(item.Val.Metadata, make(chan struct{}))
	}

	// 5. Update prometheus gauge
	metrics.RecordResourceGauge("sandbox", float64(m.sandboxes.Count()))

	// 6. Close monitor if the sandbox is deleted (double check strategy)
	for item := range m.monitorStopChan.IterBuffered() {
		if m.sandboxes.Has(item.Key) {
			continue
		}
		m.lifecycleMu.Lock()
		if !m.sandboxes.Has(item.Key) {
			m.retireMonitor(item.Key)
		}
		m.lifecycleMu.Unlock()
	}
}

func (m *Manager) reconcileStatus(id string, sb *Sandbox, state *svc.State, polled bool) error {
	unlock, _ := m.statusLocks.Acquire(context.Background(), id)
	defer unlock()
	if current, ok := m.sandboxes.Get(id); !ok || current != sb {
		return nil
	}
	legacy, recovering := sb.Status.(*legacyExitStatus)
	if !polled {
		if !recovering || !legacy.needsCheckpoint() {
			return nil
		}
		state = nil // Retry only the observation retained from a successful poll.
	} else if recovering && legacy.observe(state) {
		m.startMonitorGoroutine(sb.Metadata, make(chan struct{}))
	}
	if sb.Status != nil {
		return sb.Status.UpdateSync(func(s Status) (Status, error) {
			return UpdateStatusByState(state, s), nil
		})
	}
	if state == nil {
		logrus.Errorf("sandbox %s status is nil", id)
		m.sandboxes.Remove(id)
		return nil
	}
	sb.Status = GenerateStatusFromState(state, filepath.Join(sb.PATH, config.SandboxStatusFile))
	return nil
}

// loadSandboxes load a sandbox from root.
// when the function is called, the sandbox and the metadata should exist. If not, we drop it.
// 1. load metadata
// 2. load spec
func (m *Manager) loadSandbox(sandboxRoot string) (*Sandbox, error) {
	// read bytes from sandboxRoot/metadata.pb
	b, err := os.ReadFile(filepath.Join(sandboxRoot, config.SandboxMetaFile))
	if err != nil {
		// mv sandbox root to m.root/RecycleBin if not exist
		if os.IsNotExist(err) {
			if err2 := os.Rename(sandboxRoot, filepath.Join(m.recyclePath, filepath.Base(sandboxRoot))); err2 != nil {
				logrus.Warnf("move sandbox %s to recycle bin failed: %v", sandboxRoot, err2)
			}
			return nil, err
		}

		return nil, err
	}

	// unmarshal bytes to runtime.SandboxMetadata
	var meta runtime.SandboxMetadata
	if err = proto.Unmarshal(b, &meta); err != nil {
		return nil, err
	}

	sb := new(Sandbox)
	sb.Metadata = &meta
	sb.PATH = sandboxRoot
	sb.Status, err = LoadStatus(sandboxRoot)
	if err != nil {
		logrus.Warnf("load status for sandbox %s failed: %v", sb.Metadata.ID, err)
		return nil, err
	}

	if HandlesNydusRootLoss(meta.GetRuntimeHandler()) {
		sb.imageMountLoss = make(chan struct{}, 1)
		status := sb.Status.Get()
		if !status.hasExitResult() && (status.ImageMountLost || status.ImageMountStopPending) {
			// The normal monitor consumes the pending notification for this
			// attempt when it becomes eligible for exit observation.
			sb.imageMountLoss <- struct{}{}
		}
	}

	sb.Spec = new(spec.Spec)
	specByte, err := os.ReadFile(filepath.Join(sandboxRoot, config.SandboxSpecFile))
	if err != nil {
		logrus.Warnf("load spec for sandbox %s failed: %v", sb.Metadata.ID, err)
		return sb, nil
	}
	if err = json.Unmarshal(specByte, sb.Spec); err != nil {
		logrus.Warnf("load spec for sandbox %s failed: %v", sb.Metadata.ID, err)
		return sb, nil
	}

	return sb, nil
}

// loadSandboxes loads the sandboxes from sandbox root path.
func (m *Manager) loadSandboxes() error {
	// look for existing sandboxes from dir root
	list, err := os.ReadDir(m.root)
	if err != nil {
		logrus.Debugf("read dir %s failed: %v", m.root, err)
		if errors.Is(err, os.ErrNotExist) {
			if err = os.MkdirAll(m.root, 0755); err != nil {
				return err
			}
		} else {
			return err
		}
	}
	logrus.Debugf("manager loaded sandboxes under %s", m.root)

	m.sandboxes = cmap.New[*Sandbox]()

	// load sandbox metadata and spec
	for _, sandboxDir := range list {
		if !sandboxDir.IsDir() || !strings.HasPrefix(sandboxDir.Name(), config.SandboxPrefix) {
			logrus.Debugf("manager load skip %s", sandboxDir.Name())
			continue
		}
		sb, err := m.loadSandbox(filepath.Join(m.root, sandboxDir.Name()))
		if err != nil {
			logrus.Errorf("load sandbox %s failed: %v", sandboxDir.Name(), err)
			continue
		}
		m.bindOOM(sb)
		m.sandboxes.Set(sandboxDir.Name(), sb)
	}
	return nil
}

// Publish the attempt's notifier synchronously with Start, deletion and shutdown.
func (m *Manager) startMonitorGoroutine(metaData *runtime.SandboxMetadata, stop chan struct{}) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.stopped || metaData == nil {
		return
	}

	if m.monitorStopChan.Has(metaData.ID) {
		return
	}
	sb, ok := m.sandboxes.Get(metaData.ID)
	if !ok || sb == nil || sb.Metadata == nil || (sb.Status != nil && !sb.Status.Get().canMonitorExit()) {
		return
	}
	handler, ok := m.serviceHandler.Get(sb.Metadata.RuntimeHandler)
	if !ok {
		logrus.Errorf("runtime handler %s for %s not found, skip it", metaData.RuntimeHandler, metaData.ID)
		return
	}

	n := newExitNotifier()
	m.exitNotifiers.Set(metaData.ID, n)
	m.monitorStopChan.Set(metaData.ID, stop)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		stopper, supportsMountLoss := handler.(svc.ImageMountLossStopper)
		var mountLoss chan struct{}
		if supportsMountLoss {
			mountLoss = sb.imageMountLoss
		}
		for {
			select {
			case <-stop:
				cancel()
				return
			case <-ctx.Done():
				return
			case <-mountLoss:
				mountLoss = nil
				go m.stopAfterImageMountLoss(ctx, sb, stopper)
			}
		}
	}()
	go func() {
		defer cancel()
		m.monitorExit(ctx, sb, n, handler)
	}()
}

// A cgroup OOM can kill a systrap worker while runtime Wait stays blocked.
// Observe that failure directly and drain the rest of the sandbox.
func (m *Manager) waitRuntimeOrOOM(ctx context.Context, id, cgroupName string, oomEvent <-chan struct{}, handler svc.Handler) (svc.Exit, error, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		exit svc.Exit
		err  error
	}
	done := make(chan result, 1)
	go func() { exit, err := handler.Wait(ctx, id); done <- result{exit, err} }()
	finishOOM := func() (svc.Exit, error, bool) {
		cancel()
		if m.cgroupMgr != nil {
			if err := m.cgroupMgr.KillOnOOM(cgroupName, oomEvent); err != nil {
				if errors.Is(err, cgroupmanager.ErrStaleOOMLease) {
					return svc.Exit{}, err, false
				}
				logrus.Errorf("drain OOM sandbox %s: %v", id, err)
			}
		}
		return svc.Exit{ExitCode: 137, ExitedAt: time.Now()}, nil, true
	}
	select {
	case <-ctx.Done():
		return svc.Exit{}, ctx.Err(), false
	case r := <-done:
		// Wait and the kernel notification can become ready together. The
		// OOM path must drain survivors whichever select case wins.
		if oomEvent != nil && m.oomKilled(id, cgroupName) {
			exit, err, oom := finishOOM()
			if !errors.Is(err, cgroupmanager.ErrStaleOOMLease) {
				return exit, err, oom
			}
		}
		return r.exit, r.err, false
	case <-oomEvent:
		return finishOOM()
	}
}

func (m *Manager) bindOOM(sb *Sandbox) {
	if sb.Status.Get().canMonitorExit() {
		sb.oomEvent = m.subscribeOOM(sb.Metadata.ID, sandboxCgroupPath(sb.Spec))
	}
}

func (m *Manager) subscribeOOM(id, name string) <-chan struct{} {
	if m.cgroupMgr == nil || name == "" {
		return nil
	}
	event, err := m.cgroupMgr.OOMEvent(name)
	if err != nil {
		logrus.Warnf("subscribe OOM for %s: %v", id, err)
		return nil
	}
	return event
}

func (m *Manager) oomKilled(sandboxID, cgroupName string) bool {
	if m.cgroupMgr == nil || cgroupName == "" {
		return false
	}
	killed, err := m.cgroupMgr.OOMKilled(cgroupName)
	if err != nil {
		logrus.Warnf(
			"oom monitor: read cgroup %s flag for %s failed: %v",
			cgroupName,
			sandboxID,
			err,
		)
		return false
	}
	return killed
}

func (m *Manager) Get(id string) (*Sandbox, error) {
	if c, ok := m.sandboxes.Get(id); ok {
		return c, nil
	}
	return nil, errord.ErrNotFound
}

func (m *Manager) UpdateLabels(id string, labels map[string]string) error {
	c, ok := m.sandboxes.Get(id)
	if !ok {
		return errord.ErrNotFound
	}
	if len(labels) == 0 {
		return nil
	}
	needUpdate := false
	for k, v := range labels {
		if c.Metadata.Labels == nil {
			c.Metadata.Labels = make(map[string]string)
		}
		if c.Metadata.Labels[k] != v {
			c.Metadata.Labels[k] = v
			needUpdate = true
		}
	}
	if !needUpdate {
		return nil
	}
	return m.StoreMetadata(id, c.Metadata)
}

func (m *Manager) List(option ...ListOption) []*Sandbox {
	var sandboxes []*Sandbox
	for _, ct := range m.sandboxes.Items() {
		satisfy := true
		for _, opt := range option {
			if !opt(ct) {
				satisfy = false
				break
			}
		}
		if satisfy {
			sandboxes = append(sandboxes, ct)
		}
	}
	return sandboxes
}

// MetricsTarget is an immutable snapshot of the information needed to collect
// metrics for one running sandbox.
type MetricsTarget struct {
	SandboxID    string
	RuntimeClass string
	CgroupPath   string
	CPULimit     float64
	MetricLabels map[string]string
}

// SandboxMetricsTargets returns snapshots for running sandboxes. CgroupPath
// is empty when cgroup management is disabled; lifecycle gauges remain
// available while per-sandbox resource usage is omitted.
func (m *Manager) SandboxMetricsTargets() []MetricsTarget {
	targets := make([]MetricsTarget, 0, m.sandboxes.Count())
	for _, sb := range m.sandboxes.Items() {
		if sb == nil || sb.Status == nil {
			continue
		}
		if sb.Status.Get().State() != runtime.SandboxState_SANDBOX_STATE_RUNNING {
			continue
		}
		target, ok := sandboxMetricsTarget(sb)
		if !ok {
			continue
		}
		targets = append(targets, target)
	}
	return targets
}

func sandboxMetricsTarget(sb *Sandbox) (MetricsTarget, bool) {
	if sb == nil || sb.Metadata == nil || sb.Spec == nil ||
		sb.Metadata.ID == "" || sb.Metadata.RuntimeHandler == "" {
		return MetricsTarget{}, false
	}

	labels := make(map[string]string, len(sb.Metadata.MetricLabels)+2)
	for key, value := range sb.Metadata.MetricLabels {
		labels[key] = value
	}
	labels["sandbox_id"] = sb.Metadata.ID
	labels["runtime_class"] = sb.Metadata.RuntimeHandler
	return MetricsTarget{
		SandboxID:    sb.Metadata.ID,
		RuntimeClass: sb.Metadata.RuntimeHandler,
		CgroupPath:   sandboxCgroupPath(sb.Spec),
		CPULimit:     sandboxCPULimit(sb.Spec),
		MetricLabels: labels,
	}, true
}

func sandboxCgroupPath(s *spec.Spec) string {
	if s != nil {
		if name := s.Annotations[config.ResourceAnnotationKeyPrefix+config.ResourceNameCgroup]; name != "" {
			return name
		}
		if s.Linux != nil {
			return s.Linux.CgroupsPath
		}
	}
	return ""
}

func (m *Manager) notifySandboxStopped(sb *Sandbox) {
	m.lifecycleMu.Lock()
	callback := m.OnSandboxStopped
	m.lifecycleMu.Unlock()
	if callback == nil {
		return
	}
	target, ok := sandboxMetricsTarget(sb)
	if ok {
		callback(target)
	}
}

// SetSandboxStoppedCallback installs a local metrics callback while recovery
// monitors may already be running. The callback must not perform network I/O.
func (m *Manager) SetSandboxStoppedCallback(callback func(MetricsTarget)) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.OnSandboxStopped = callback
}

func sandboxCPULimit(sandboxSpec *spec.Spec) float64 {
	if sandboxSpec == nil || sandboxSpec.Linux == nil || sandboxSpec.Linux.Resources == nil ||
		sandboxSpec.Linux.Resources.CPU == nil {
		return 0
	}
	cpu := sandboxSpec.Linux.Resources.CPU
	if cpu.Quota != nil && cpu.Period != nil && *cpu.Quota > 0 && *cpu.Period > 0 {
		return float64(*cpu.Quota) / float64(*cpu.Period)
	}
	if cpu.Shares != nil && *cpu.Shares > 0 {
		return float64(*cpu.Shares) / 1024.0
	}
	return 0
}

type ListOption func(*Sandbox) bool

func ListFilterByState(state runtime.SandboxState) ListOption {
	return func(c *Sandbox) bool {
		return c.Status.Get().State() == state
	}
}

func ListFilterById(id string) ListOption {
	return func(c *Sandbox) bool {
		if c == nil || c.Metadata == nil {
			logrus.Errorf("ListFilterById: Got invalid sandbox %+v", c)
			return false
		}
		return c.Metadata.ID == id
	}
}

func ListFilterByLabels(labels map[string]string) ListOption {
	return func(c *Sandbox) bool {
		if c == nil || c.Metadata == nil {
			logrus.Errorf("ListFilterByLabels: Got invalid sandbox %+v", c)
			return false
		}

		if len(labels) == 0 {
			return true
		}

		if c.Metadata.Labels == nil {
			return false
		}

		for k, v := range labels {
			if c.Metadata.Labels[k] != v && v != "" {
				return false
			}
		}
		return true
	}
}

func (m *Manager) ReserveID(requestedID string) (string, error) {
	if m.idGenerator.Len() >= m.maxSandboxNum {
		return "", errord.ErrSandboxNumExceed
	}
	id := requestedID
	if id == "" {
		var err error
		id, err = m.idGenerator.Next()
		if err != nil {
			return "", err
		}
	} else {
		if !config.IsValidSandboxID(id) {
			return "", fmt.Errorf(
				"sandbox id %q must use %s<suffix> as one path component: %w",
				id, config.SandboxIDPrefix, errord.ErrInvalidArgument,
			)
		}
		if !m.idGenerator.Reserve(id) {
			return "", fmt.Errorf("sandbox %s: %w", id, errord.ErrAlreadyExists)
		}
	}
	// An incomplete Delete may leave a status checkpoint, even if the ID
	// has been retired in memory. A new attempt must own a fresh bundle.
	root := filepath.Join(m.root, id)
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return id, nil
	}
	if err == nil && info.IsDir() {
		// Preparations that fail before publication can leave an empty
		// parent after rolling back their files. It contains no old state.
		var dir *os.File
		dir, err = os.Open(root)
		if err == nil {
			_, err = dir.Readdirnames(1)
			_ = dir.Close()
			if errors.Is(err, io.EOF) {
				return id, nil
			}
		}
	}
	m.ReleaseID(id)
	if err != nil {
		return "", fmt.Errorf("inspect sandbox %s bundle: %w", id, errors.Join(errord.ErrUnavailable, err))
	}
	return "", fmt.Errorf("sandbox %s still has a bundle: %w", id, errord.ErrAlreadyExists)
}

func (m *Manager) ReleaseID(id string) {
	if m.idGenerator == nil {
		return
	}
	m.idGenerator.Release(id)
}

func (or OccupiedResource) ToLabels() map[string]string {
	annotations := make(map[string]string)
	for r, key := range or.Resources {
		annotations[config.ResourceAnnotationKeyPrefix+r] = key
	}
	return annotations
}

type OccupiedResource struct {
	ID        string
	Resources map[string]string
}

func (m *Manager) CollectResourceByID(id string) (OccupiedResource, error) {
	return loadOccupiedResources(m.root, id)
}

func loadOccupiedResources(root, id string) (OccupiedResource, error) {
	var resource OccupiedResource
	specPath, err := util.JoinWithinRoot(root, id, config.SandboxSpecFile)
	if err != nil {
		return resource, err
	}
	oci, err := svc.LoadSpec(specPath)
	if err != nil {
		return resource, err
	}
	resource.ID = id
	resource.Resources = make(map[string]string)
	for resourceName, key := range oci.Annotations {
		if strings.HasPrefix(resourceName, config.ResourceAnnotationKeyPrefix) {
			resourceName = strings.TrimPrefix(resourceName, config.ResourceAnnotationKeyPrefix)
			resource.Resources[resourceName] = key
		}
	}

	if resource.Resources[config.ResourceNameCgroup] == "" && oci.Linux != nil && oci.Linux.CgroupsPath != "" {
		resource.Resources[config.ResourceNameCgroup] = oci.Linux.CgroupsPath
	}
	logrus.Debugf("collect resource for %s success, details: %+v", id, resource.Resources)
	return resource, nil
}

func (m *Manager) CleanSandboxRoot(id string) {
	sandboxRoot, err := util.JoinWithinRoot(m.root, id)
	if err != nil {
		logrus.Warnf("refuse to clean sandbox %q: %v", id, err)
		return
	}
	if err := os.RemoveAll(sandboxRoot); err != nil {
		// Try again
		if strings.Contains(err.Error(), "directory not empty") {
			err = os.RemoveAll(sandboxRoot)
			if err != nil {
				logrus.Warnf("remove sandbox %s root failed: %v", sandboxRoot, err)
			}
		}
	}
}

func (m *Manager) Delete(id string) {
	// Keep the ID reserved until root cleanup and exit notifications finish.
	defer m.ReleaseID(id)
	unlock, _ := m.statusLocks.Acquire(context.Background(), id)
	defer unlock()

	if sb, ok := m.sandboxes.Get(id); ok {
		m.notifySandboxStopped(sb)
	}

	// clean root file.
	m.CleanSandboxRoot(id)

	if !m.sandboxes.Has(id) {
		return
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.sandboxes.Remove(id)

	// Close monitor after m.sandboxes.Remove(id) to avoid the race condition
	// that stop monitor first then housekeeping loop sandboxes and start monitor once again.
	m.retireMonitor(id)
}

// The caller holds lifecycleMu across removing the monitor and its notifier.
func (m *Manager) retireMonitor(id string) {
	m.stopMonitor(id)
	if n, ok := m.exitNotifiers.Pop(id); ok {
		n.publish(Status{}, errord.ErrNotFound)
	}
}

func (m *Manager) stopMonitor(id string) {
	if stopChan, exists := m.monitorStopChan.Pop(id); exists {
		close(stopChan)
	}
}

func (m *Manager) ReceiveEvent(event Event) {
	switch event.Type {
	case EventTypeCreate, EventTypeDelete, EventTypeExit:
		// Resolve attempt-specific operations before the ID can be reused.
		m.syncEvent(event)
		return
	}
	select {
	case m.syncEventChan <- event:
		logrus.Debugf("receive event: %+v", event)
	case <-m.stopChan:
		logrus.Debugf("ignore event after sandbox manager shutdown: %+v", event)
	}
}
