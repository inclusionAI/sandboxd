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

package oci

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/sys/mountinfo"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/diskusage"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageconfig"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

const (
	containerNamePrefix = "akernel-oci-"
	// Rebuild trees extracted before hard links were confined to the
	// layer root. Existing mounts retain their original storage keys.
	materializedCachePrefix = "v8:"

	// PruneInterval is the interval between background disk-pressure GC checks.
	PruneInterval = 2 * time.Minute
	// defaultGlobalLayerWorkers limits global concurrent layer extraction.
	defaultGlobalLayerWorkers = 4
	// DefaultLayerZeroRefTTL is the default TTL for unreferenced layers and lowerdirs.
	DefaultLayerZeroRefTTL = 30 * time.Minute

	retiredTreePrefix = "tmp-gc-"
	diskUsageGCStart  = 0.85
	diskUsageGCStop   = 0.75
)

// Config holds the OCI configuration parsed from config file.
type Config struct {
	Registry *struct {
		Proxy *ProxyConfig `json:"proxy,omitempty"`
	} `json:"registry,omitempty"`
	Oss *struct {
		Proxy *ProxyConfig `json:"proxy,omitempty"`
	} `json:"oss,omitempty"`
}

// ProxyConfig mirrors distillfs.ProxyConfig for config parsing.
type ProxyConfig struct {
	Url string `json:"url"`
}

// proxyURL returns the effective HTTP proxy URL from config.
func (c *Config) proxyURL() string {
	if proxy := c.registryProxyURL(); proxy != "" {
		return proxy
	}
	if c == nil {
		return ""
	}
	if c.Oss != nil && c.Oss.Proxy != nil && c.Oss.Proxy.Url != "" {
		return c.Oss.Proxy.Url
	}
	return ""
}

func (c *Config) registryProxyURL() string {
	if c != nil && c.Registry != nil && c.Registry.Proxy != nil {
		return c.Registry.Proxy.Url
	}
	return ""
}

// Manager manages local OCI layer extraction and readonly overlay mounts.
type Manager struct {
	root      string
	layersDir string
	chainsDir string
	mountsDir string
	proxy     string

	registryProxy string
	registry      *imageregistry.Client
	store         *metadataStore

	mutex sync.Mutex
	// image_url -> container info
	containers map[string]*ContainerInfo
	imageLocks map[string]*imageLockEntry
	layerLocks map[string]*imageLockEntry
	chainLocks map[string]*imageLockEntry

	stopOnce sync.Once
	stopCh   chan struct{}

	now       func() time.Time
	mountFn   func(target string, lowerDirs []string) error
	unmountFn func(target string) error
	diskUsage func(path string) (float64, error)
	removeAll func(string) error
	readMnts  func() (map[string]*mountinfo.Info, bool, error)

	// Startup reconciliation hands these paths to the single GC loop.
	// A replacement fs can reuse the record, so never retry its parent.
	pendingRetiredTrees map[string]struct{}

	layerWorkers  int
	layerJobs     chan layerExtractJob
	layerPoolWG   sync.WaitGroup
	layerPoolOnce sync.Once
	layerPoolMu   sync.Mutex
	layerTTL      time.Duration
}

type imageLockEntry struct {
	gate chan struct{}
	refs int
}

// ContainerInfo stores mount-related information.
type ContainerInfo struct {
	MountID       string
	ImageURL      string
	MountPath     string
	LayerDigests  []string
	ChainIDs      []string
	LowerDirs     []string
	Env           []string
	ImageProcess  *imageconfig.Process
	CreatedAtUnix int64
}

func (rec *OciMountRecord) containerInfo() *ContainerInfo {
	return &ContainerInfo{
		MountID:       rec.MountID,
		ImageURL:      rec.ImageURL,
		MountPath:     rec.MountPath,
		LayerDigests:  append([]string(nil), rec.LayerDigests...),
		ChainIDs:      append([]string(nil), rec.ChainIDs...),
		LowerDirs:     append([]string(nil), rec.LowerDirs...),
		Env:           append([]string(nil), rec.Env...),
		ImageProcess:  imageconfig.Clone(rec.ImageProcess),
		CreatedAtUnix: rec.CreatedAtUnix,
	}
}

// NewManager creates a new OCI manager.
// sharedRegistryClient is optional. If nil, an anonymous registry client is used.
func NewManager(rootWorkDir string, cfgTempPath string, sharedRegistryClient ...*imageregistry.Client) (*Manager, error) {
	return NewManagerWithZeroRefTTL(rootWorkDir, cfgTempPath, DefaultLayerZeroRefTTL, sharedRegistryClient...)
}

// NewManagerWithZeroRefTTL creates an OCI manager with a node-wide zero-reference
// TTL. Zero disables time-based GC for layers and lowerdirs; disk-pressure GC
// remains enabled. Negative durations are rejected before starting any workers.
func NewManagerWithZeroRefTTL(rootWorkDir string, cfgTempPath string, zeroRefTTL time.Duration, sharedRegistryClient ...*imageregistry.Client) (*Manager, error) {
	if zeroRefTTL < 0 {
		return nil, fmt.Errorf("OCI zero-reference TTL must be nonnegative")
	}
	root := filepath.Join(rootWorkDir, "oci")
	layersDir := filepath.Join(root, "layers")
	chainsDir := filepath.Join(root, "lowerdirs")
	mountsDir := filepath.Join(root, "mounts")
	dbPath := filepath.Join(root, "metadata.db")

	var proxy, registryProxy string
	if cfgTempPath != "" {
		cfg, err := loadConfig(cfgTempPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load config: %w", err)
		}
		proxy = cfg.proxyURL()
		registryProxy = cfg.registryProxyURL()
		if proxy != "" {
			logrus.Infof("OCI manager HTTP proxy: %s", proxy)
		} else {
			logrus.Warn("OCI manager proxy not configured, falling back to direct registry access")
		}
	}

	if err := os.MkdirAll(layersDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create layers dir %s: %w", layersDir, err)
	}
	if err := os.MkdirAll(chainsDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create lowerdirs dir %s: %w", chainsDir, err)
	}
	if err := os.MkdirAll(mountsDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create mounts dir %s: %w", mountsDir, err)
	}

	store, err := openMetadataStore(dbPath)
	if err != nil {
		return nil, err
	}

	var registryClient *imageregistry.Client
	if len(sharedRegistryClient) > 0 && sharedRegistryClient[0] != nil {
		registryClient = sharedRegistryClient[0]
	} else {
		registryClient, err = imageregistry.NewClient("")
		if err != nil {
			store.close()
			return nil, fmt.Errorf("failed to create registry client: %w", err)
		}
	}

	mgr := &Manager{
		root:      root,
		layersDir: layersDir,
		chainsDir: chainsDir,
		mountsDir: mountsDir,
		proxy:     proxy,

		registryProxy: registryProxy,

		registry:   registryClient,
		store:      store,
		containers: make(map[string]*ContainerInfo),
		imageLocks: make(map[string]*imageLockEntry),
		layerLocks: make(map[string]*imageLockEntry),
		chainLocks: make(map[string]*imageLockEntry),
		stopCh:     make(chan struct{}),
		now:        time.Now,
		mountFn:    defaultOverlayMount,
		unmountFn:  defaultOverlayUnmount,
		diskUsage:  defaultDiskUsage,
		removeAll:  os.RemoveAll,
		readMnts: func() (map[string]*mountinfo.Info, bool, error) {
			return readManagedMounts(mountsDir)
		},
		layerWorkers: defaultGlobalLayerWorkers,
		layerTTL:     zeroRefTTL,
	}
	logrus.Infof("OCI zero-reference TTL: %s; disk-pressure GC remains enabled", zeroRefTTL)

	if err := mgr.reconcileState(); err != nil {
		logrus.Warnf("failed to reconcile OCI metadata at startup: %v", err)
	}

	go mgr.pruneImagesLoop()
	return mgr, nil
}

// RegistryProxyURL returns the Registry proxy from the image backend template.
func (m *Manager) RegistryProxyURL() string {
	if m == nil {
		return ""
	}
	return m.registryProxy
}

// loadConfig loads the configuration from the given file path.
func loadConfig(cfgPath string) (*Config, error) {
	file, err := os.Open(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	var cfg Config
	if err = json.NewDecoder(file).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}
	return &cfg, nil
}

// pruneImagesLoop runs GC checks on interval.
func (m *Manager) pruneImagesLoop() {
	ticker := time.NewTicker(PruneInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := m.gcLayers(); err != nil {
				logrus.Warnf("OCI GC check failed: %v", err)
			}
		case <-m.stopCh:
			return
		}
	}
}

func (m *Manager) gcLayers() error {
	return m.gcLayersWithContext(context.Background())
}

func (m *Manager) gcLayersWithContext(ctx context.Context) error {
	timing, _ := StartOCITimedOperation(ctx, "oci.GCLayers", m.root)
	defer timing.End()

	for path := range m.pendingRetiredTrees {
		if err := m.removeAll(path); err != nil {
			logrus.WithError(err).Warnf("failed to remove retired cache tree %s", path)
			continue
		}
		delete(m.pendingRetiredTrees, path)
	}

	stageStart := time.Now()
	if err := m.gcChainsByTTL(); err != nil {
		timing.RecordError(err)
		return err
	}
	timing.Stage("chain_ttl_gc", time.Since(stageStart))

	stageStart = time.Now()
	if err := m.gcLayersByTTL(); err != nil {
		timing.RecordError(err)
		return err
	}
	timing.Stage("ttl_gc", time.Since(stageStart))

	stageStart = time.Now()
	if err := m.gcChainsByDiskPressure(); err != nil {
		timing.RecordError(err)
		return err
	}
	timing.Stage("chain_disk_pressure_gc", time.Since(stageStart))

	stageStart = time.Now()
	if err := m.gcLayersByDiskPressure(); err != nil {
		timing.RecordError(err)
		return err
	}
	timing.Stage("disk_pressure_gc", time.Since(stageStart))

	return nil
}

// MountImage pulls and extracts OCI layers, then mounts a readonly overlay rootfs.
func (m *Manager) MountImage(imageURL string) (string, []string, error) {
	return m.MountImageWithContext(context.Background(), imageURL)
}

// MountImageWithContext pulls and extracts OCI layers, then mounts a readonly overlay rootfs.
// Returns the mount path, environment variables from the image config, and any error.
func (m *Manager) MountImageWithContext(ctx context.Context, imageURL string) (string, []string, error) {
	mountPath, envVars, _, err := m.MountImageConfigWithContext(ctx, imageURL)
	return mountPath, envVars, err
}

// MountImageConfigWithContext is MountImageWithContext plus the OCI process
// metadata needed for inherited image startup.
func (m *Manager) MountImageConfigWithContext(ctx context.Context, imageURL string) (mountPath string, envVars []string, imageProcess *imageconfig.Process, retErr error) {
	defer func() { retErr = imageregistry.ClassifyError(retErr) }()
	timing, ctx := StartOCITimedOperation(ctx, "oci.MountImage", imageURL)
	defer timing.End()
	opStart := time.Now()
	logrus.Infof("OCI mount start: image=%s", imageURL)
	defer func() {
		if retErr != nil {
			logrus.Warnf("OCI mount failed: image=%s cost=%s err=%v", imageURL, time.Since(opStart), retErr)
		}
	}()

	stageStart := time.Now()
	if imageURL == "" {
		err := fmt.Errorf("imageURL is required")
		timing.RecordError(err)
		return "", nil, nil, err
	}
	timing.Stage("validate_request", time.Since(stageStart))

	unlockImage, err := m.acquireImageLockWithContext(ctx, imageURL)
	if err != nil {
		return "", nil, nil, err
	}
	defer unlockImage()

	var (
		txn               *OciMountTxnRecord
		layerKeys         []string
		lowerKeys         []string
		mountAttempted    bool
		rollbackResources = true
	)
	defer func() {
		if rollbackResources {
			if txn == nil {
				m.rollbackReservedLayerRefs(layerKeys)
				m.rollbackReservedChainRefs(lowerKeys)
			} else if err := m.discardMountTransaction(txn, mountAttempted); err != nil {
				retErr = errors.Join(retErr, err)
			}
		}
	}()

	stageStart = time.Now()
	if info := m.getContainer(imageURL); info != nil {
		timing.Stage("reuse_in_memory_mount", time.Since(stageStart))
		logrus.Infof("OCI mount reuse in-memory: image=%s mount_path=%s cost=%s", imageURL, info.MountPath, time.Since(opStart))
		return info.MountPath, info.Env, imageconfig.Clone(info.ImageProcess), nil
	}

	// Reuse mounted state restored from BoltDB after restart.
	rec, err := m.readVerifiedMount(imageURL)
	if err != nil {
		return "", nil, nil, err
	}
	if rec != nil {
		info := rec.containerInfo()
		m.setContainer(imageURL, info)
		timing.Stage("reuse_persisted_mount", time.Since(stageStart))
		logrus.Infof("OCI mount reuse persisted: image=%s mount_path=%s cost=%s", imageURL, rec.MountPath, time.Since(opStart))
		return rec.MountPath, rec.Env, imageconfig.Clone(info.ImageProcess), nil
	}
	if pending, err := m.store.getMountTxn(imageURL); err != nil {
		return "", nil, nil, fmt.Errorf("read OCI mount transaction for %s: %w", imageURL, err)
	} else if pending != nil {
		if err := ctx.Err(); err != nil {
			return "", nil, nil, err
		}
		if err := m.discardMountTransaction(pending, true); err != nil {
			return "", nil, nil, fmt.Errorf("finish pending OCI mount rollback for %s: %w", imageURL, err)
		}
	}
	timing.Stage("check_existing_mount", time.Since(stageStart))

	stageStart = time.Now()
	mountID := generateContainerID(imageURL)
	timing.Stage("prepare_mount_id", time.Since(stageStart))

	resolved, err := m.resolveImageLayers(ctx, imageURL, timing.Stage)
	if err != nil {
		timing.RecordError(err)
		return "", nil, nil, err
	}
	envVars, imageProcess = resolved.Env, resolved.ImageProcess
	layerKeys = resolved.LayerKeys

	if err := ctx.Err(); err != nil {
		return "", nil, nil, err
	}
	stageStart = time.Now()
	var chainPaths []string
	chainPaths, lowerKeys, err = m.ensureChainLowerDirs(ctx, resolved.LayerDigests, resolved.LayerPaths)
	if err != nil {
		timing.RecordError(err)
		return "", nil, nil, err
	}
	timing.Stage("prepare_lowerdirs", time.Since(stageStart))

	lowerDirs := reverseCopy(chainPaths)
	mountPath = filepath.Join(m.mountsDir, mountID, "merged")
	preparedTxn := &OciMountTxnRecord{
		Identity:      &mountIdentity{LayerDigests: identifierStrings(resolved.LayerDigests), ChainIDs: identifierStrings(resolved.ChainIDs)},
		Env:           append([]string(nil), envVars...),
		ImageProcess:  imageconfig.Clone(imageProcess),
		ImageURL:      imageURL,
		MountID:       mountID,
		MountPath:     mountPath,
		LayerDigests:  append([]string(nil), layerKeys...),
		ChainIDs:      append([]string(nil), lowerKeys...),
		LowerDirs:     append([]string(nil), lowerDirs...),
		CreatedAtUnix: m.now().Unix(),
	}
	stageStart = time.Now()
	if err := m.store.putMountTxn(preparedTxn); err != nil {
		err = fmt.Errorf("failed to persist mount transaction for %s: %w", imageURL, err)
		timing.RecordError(err)
		return "", nil, nil, err
	}
	txn = preparedTxn
	timing.Stage("persist_mount_txn", time.Since(stageStart))

	stageStart = time.Now()
	if err := os.MkdirAll(mountPath, 0755); err != nil {
		err = fmt.Errorf("failed to create mount path %s: %w", mountPath, err)
		timing.RecordError(err)
		return "", nil, nil, err
	}

	if err := ctx.Err(); err != nil {
		return "", nil, nil, err
	}
	mountAttempted = true
	if err := m.mountFn(mountPath, lowerDirs); err != nil {
		err = fmt.Errorf("failed to mount overlay rootfs for %s: %w", imageURL, err)
		timing.RecordError(err)
		return "", nil, nil, err
	}
	timing.Stage("overlay_mount", time.Since(stageStart))

	record := OciMountRecord(*txn)
	record.CreatedAtUnix = m.now().Unix()
	stageStart = time.Now()
	if err := m.store.publishMount(&record); err != nil {
		err = fmt.Errorf("failed to persist oci mount metadata: %w", err)
		timing.RecordError(err)
		return "", nil, nil, err
	}
	timing.Stage("persist_mount_record", time.Since(stageStart))

	m.setContainer(imageURL, record.containerInfo())
	if immutableReference(imageURL) {
		if err := m.store.putImmutableImage(&resolved.immutableImageRecord); err != nil {
			logrus.WithError(err).Warn("could not cache immutable OCI image metadata")
		}
	}
	rollbackResources = false
	logrus.Infof("OCI mount success: image=%s mount_id=%s mount_path=%s layers=%d cost=%s", imageURL, mountID, mountPath, len(layerKeys), time.Since(opStart))

	return mountPath, envVars, imageconfig.Clone(imageProcess), nil
}

// ImageProcessWithContext returns process metadata for a mounted image. Mount
// records created before process metadata was introduced are upgraded lazily,
// so ordinary cached mounts remain usable without registry access.
func (m *Manager) ImageProcessWithContext(ctx context.Context, imageURL string) (_ *imageconfig.Process, retErr error) {
	defer func() { retErr = imageregistry.ClassifyError(retErr) }()
	if imageURL == "" {
		return nil, fmt.Errorf("imageURL is required")
	}
	unlockImage, err := m.acquireImageLockWithContext(ctx, imageURL)
	if err != nil {
		return nil, err
	}
	defer unlockImage()

	info := m.getContainer(imageURL)
	if info == nil {
		rec, err := m.readVerifiedMount(imageURL)
		if err != nil {
			return nil, err
		}
		if rec == nil {
			return nil, fmt.Errorf("OCI image %s is not mounted", imageURL)
		}
		info = rec.containerInfo()
		m.setContainer(imageURL, info)
	}
	if info.ImageProcess != nil {
		return imageconfig.Clone(info.ImageProcess), nil
	}

	img, err := m.fetchImage(ctx, imageURL)
	if err != nil {
		return nil, err
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("failed to read image config for %s: %w", imageURL, err)
	}
	// A mount can carry identifiers that do not appear in ContainerInfo.
	// Backfill only the process fields on the record we already own.
	rec, err := m.store.getMount(imageURL)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("OCI image %s is not mounted", imageURL)
	}
	rec.ImageProcess = imageconfig.FromOCI(cfg.Config)
	if rec.CreatedAtUnix == 0 {
		rec.CreatedAtUnix = m.now().Unix()
	}
	if err := m.store.putMount(rec); err != nil {
		return nil, fmt.Errorf("persist image process config for %s: %w", imageURL, err)
	}
	info.ImageProcess = imageconfig.Clone(rec.ImageProcess)
	m.setContainer(imageURL, info)
	return rec.ImageProcess, nil
}

type layerExtractJob struct {
	ctx      context.Context
	index    int
	layer    v1.Layer
	resultCh chan<- layerExtractResult
}

type layerExtractResult struct {
	digest layerDigest
	index  int
	rec    *LayerRecord
	err    error
}

func (m *Manager) extractLayersWithWorkers(ctx context.Context, layers []v1.Layer) ([]layerDigest, []string, error) {
	if len(layers) == 0 {
		return nil, nil, nil
	}
	m.ensureLayerWorkerPool()
	batchStart := time.Now()
	logrus.Infof("OCI layer extraction start: layers=%d workers=%d", len(layers), m.layerWorkers)

	results := make(chan layerExtractResult, len(layers))
	submitted := 0
	var submitErr error
submitLoop:
	for i, layer := range layers {
		select {
		case <-ctx.Done():
			submitErr = fmt.Errorf("layer extraction canceled: %w", ctx.Err())
			logrus.Warnf("OCI layer extraction canceled before submit: submitted=%d/%d cost=%s err=%v", submitted, len(layers), time.Since(batchStart), submitErr)
			break submitLoop
		case <-m.stopCh:
			err := fmt.Errorf("oci manager is closing")
			logrus.Warnf("OCI layer extraction interrupted before submit: submitted=%d/%d cost=%s err=%v", submitted, len(layers), time.Since(batchStart), err)
			return nil, nil, err
		case m.layerJobs <- layerExtractJob{
			ctx:      ctx,
			index:    i,
			layer:    layer,
			resultCh: results,
		}:
			submitted++
		}
	}

	layerDigests := make([]layerDigest, len(layers))
	layerPaths := make([]string, len(layers))
	firstErr := submitErr
	success := 0
	for i := 0; i < submitted; i++ {
		var res layerExtractResult
		select {
		case <-m.stopCh:
			err := fmt.Errorf("oci manager is closing")
			logrus.Warnf("OCI layer extraction interrupted while waiting results: received=%d/%d cost=%s err=%v", i, submitted, time.Since(batchStart), err)
			return nil, nil, err
		case res = <-results:
		}
		if ctx.Err() != nil && firstErr == nil {
			firstErr = fmt.Errorf("layer extraction canceled: %w", ctx.Err())
		}
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		layerDigests[res.index] = res.digest
		layerPaths[res.index] = res.rec.Path
		success++
	}
	if firstErr != nil {
		m.rollbackReservedLayerRefs(layerStorageKeys(layerDigests))
		logrus.Warnf("OCI layer extraction failed: submitted=%d success=%d cost=%s err=%v", submitted, success, time.Since(batchStart), firstErr)
		return nil, nil, firstErr
	}
	logrus.Infof("OCI layer extraction finished: submitted=%d success=%d cost=%s", submitted, success, time.Since(batchStart))
	return layerDigests, layerPaths, nil
}

func (m *Manager) ensureLayerWorkerPool() {
	m.layerPoolMu.Lock()
	defer m.layerPoolMu.Unlock()

	m.layerPoolOnce.Do(func() {
		workers := m.layerWorkers
		if workers <= 0 {
			workers = 1
		}
		m.layerWorkers = workers

		queueSize := workers * 4
		if queueSize < workers {
			queueSize = workers
		}
		m.layerJobs = make(chan layerExtractJob, queueSize)

		for i := 0; i < workers; i++ {
			m.layerPoolWG.Add(1)
			go func() {
				defer m.layerPoolWG.Done()
				for {
					select {
					case <-m.stopCh:
						return
					case job := <-m.layerJobs:
						job.resultCh <- m.extractOne(job)
					}
				}
			}()
		}
	})
}

func (m *Manager) UnmountImage(imageURL string) error {
	return m.UnmountImageWithContext(context.Background(), imageURL)
}

// ListMountedImageURLs returns all currently mounted OCI image URLs.
func (m *Manager) ListMountedImageURLs() ([]string, error) {
	details, err := m.ListMountedDetails()
	if err != nil {
		return nil, err
	}
	imageURLs := make([]string, 0, len(details))
	for _, rec := range details {
		imageURLs = append(imageURLs, rec.ImageURL)
	}
	return imageURLs, nil
}

// ListMountedDetails returns detailed metadata of all currently mounted OCI images.
func (m *Manager) ListMountedDetails() ([]OciMountRecord, error) {
	records, err := m.store.listMounts()
	if err != nil {
		return nil, fmt.Errorf("failed to list oci mounts: %w", err)
	}
	details := make([]OciMountRecord, 0, len(records))
	for _, rec := range records {
		if rec == nil || rec.ImageURL == "" {
			continue
		}
		digests, chains := rec.LayerDigests, rec.ChainIDs
		if rec.Identity != nil {
			digests, chains = rec.Identity.LayerDigests, rec.Identity.ChainIDs
		}
		details = append(details, OciMountRecord{
			ImageURL:      rec.ImageURL,
			MountID:       rec.MountID,
			MountPath:     rec.MountPath,
			LayerDigests:  append([]string(nil), digests...),
			ChainIDs:      append([]string(nil), chains...),
			LowerDirs:     append([]string(nil), rec.LowerDirs...),
			CreatedAtUnix: rec.CreatedAtUnix,
		})
		if rec.Identity == nil {
			m.decodeLegacyMountDetails(&details[len(details)-1])
		}
	}
	sort.Slice(details, func(i, j int) bool {
		return details[i].ImageURL < details[j].ImageURL
	})
	return details, nil
}

// UnmountImageWithContext unmounts an OCI overlay mount and updates layer references.
func (m *Manager) UnmountImageWithContext(ctx context.Context, imageURL string) (retErr error) {
	timing, _ := StartOCITimedOperation(ctx, "oci.UnmountImage", imageURL)
	defer timing.End()
	opStart := time.Now()
	logrus.Infof("OCI unmount start: image=%s", imageURL)
	defer func() {
		if retErr != nil {
			logrus.Warnf("OCI unmount failed: image=%s cost=%s err=%v", imageURL, time.Since(opStart), retErr)
		}
	}()

	stageStart := time.Now()
	if imageURL == "" {
		err := fmt.Errorf("imageURL is required")
		timing.RecordError(err)
		return err
	}
	timing.Stage("validate_request", time.Since(stageStart))

	unlockImage := m.acquireImageLock(imageURL)
	defer unlockImage()

	stageStart = time.Now()
	info := m.getContainer(imageURL)
	if info == nil {
		rec, err := m.store.getMount(imageURL)
		if err != nil {
			err = fmt.Errorf("failed to query mount metadata for %s: %w", imageURL, err)
			timing.RecordError(err)
			return err
		}
		if rec == nil {
			err = fmt.Errorf("image %s is not mounted", imageURL)
			timing.RecordError(err)
			return err
		}
		info = rec.containerInfo()
	}
	timing.Stage("lookup_mount", time.Since(stageStart))

	stageStart = time.Now()
	if err := m.unmountManagedTarget(info.MountPath); err != nil {
		err = fmt.Errorf("failed to unmount overlay at %s: %w", info.MountPath, err)
		timing.RecordError(err)
		return err
	}
	timing.Stage("overlay_unmount", time.Since(stageStart))

	// The mount is already detached. Keep on-disk ownership for retries if
	// the atomic release fails, but never return an unmounted cached path.
	m.deleteContainer(imageURL)
	stageStart = time.Now()
	if err := m.store.releaseMount(imageURL, m.now().Unix()); err != nil {
		err = fmt.Errorf("failed to release mount metadata for %s: %w", imageURL, err)
		timing.RecordError(err)
		return err
	}
	timing.Stage("release_mount_record", time.Since(stageStart))

	m.removeUnmountedTarget(info.MountPath)
	logrus.Infof("OCI unmount success: image=%s mount_path=%s layers=%d cost=%s", imageURL, info.MountPath, len(info.LayerDigests), time.Since(opStart))

	return nil
}

// Close stops background workers and releases resources.
func (m *Manager) Close() error {
	m.layerPoolMu.Lock()
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
	m.layerPoolWG.Wait()
	m.layerPoolMu.Unlock()

	m.mutex.Lock()
	images := make([]string, 0, len(m.containers))
	for imageURL := range m.containers {
		images = append(images, imageURL)
	}
	m.mutex.Unlock()

	for _, imageURL := range images {
		if err := m.UnmountImage(imageURL); err != nil {
			logrus.Warnf("failed to unmount image %s during shutdown: %v", imageURL, err)
		}
	}

	return m.store.close()
}

func (m *Manager) fetchImage(ctx context.Context, imageURL string) (v1.Image, error) {
	img, err := m.registry.FetchImageWithFallback(ctx, imageURL, m.proxy)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch OCI image %s: %w", imageURL, err)
	}
	return img, nil
}

func (m *Manager) ensureLayerExtracted(layer v1.Layer) (*LayerRecord, error) {
	res := m.extractOne(layerExtractJob{ctx: context.Background(), layer: layer})
	return res.rec, res.err
}

func (m *Manager) extractOne(job layerExtractJob) layerExtractResult {
	res := layerExtractResult{index: job.index}
	if err := job.ctx.Err(); err != nil {
		res.err = err
		return res
	}
	hash, err := job.layer.Digest()
	if err != nil {
		res.err = fmt.Errorf("failed to get layer digest: %w", err)
		return res
	}
	res.digest = layerDigest(hash.String())
	res.rec, res.err = m.ensureLayerExtractedWithContext(job.ctx, job.layer, res.digest)
	return res
}

func (m *Manager) ensureLayerExtractedWithContext(ctx context.Context, layer v1.Layer, digest layerDigest) (*LayerRecord, error) {
	start := time.Now()
	layerKey := digest.key()
	unlockLayer, err := m.acquireLayerLockWithContext(ctx, layerKey)
	if err != nil {
		return nil, err
	}
	defer unlockLayer()

	rec, err := m.store.getLayer(layerKey)
	if err != nil {
		return nil, fmt.Errorf("failed to read layer metadata %s: %w", layerKey, err)
	}
	layerDir, err := m.store.getOrCreateLayerDir(layerKey)
	if err != nil {
		return nil, fmt.Errorf("failed to allocate layer dir for %s: %w", layerKey, err)
	}
	layerRoot := filepath.Join(m.layersDir, layerDir)
	layerPath := filepath.Join(layerRoot, "fs")

	if rec != nil && layerReady(rec.Path) {
		rec, err = m.store.incrementLayerRef(layerKey, m.now().Unix())
		if err != nil {
			return nil, fmt.Errorf("failed to reserve layer metadata %s: %w", layerKey, err)
		}
		logrus.Infof("OCI layer cache hit: digest=%s path=%s ref_count=%d cost=%s", layerKey, rec.Path, rec.RefCount, time.Since(start))
		return rec, nil
	}

	// Never rebuild a tree underneath a mount or in-flight reservation.
	if rec != nil && rec.RefCount > 0 {
		return nil, fmt.Errorf("incomplete OCI layer %s still has %d references", layerKey, rec.RefCount)
	}
	// Recovery for crash window: tree and index were published before BoltDB.
	if layerReady(layerPath) {
		size, err := dirSizeBytes(layerPath)
		if err != nil {
			return nil, fmt.Errorf("failed to stat recovered layer path %s: %w", layerPath, err)
		}
		rec = &LayerRecord{
			Digest:        layerKey,
			Path:          layerPath,
			SizeBytes:     size,
			RefCount:      1,
			RefZeroAtUnix: 0,
			LastUsedUnix:  m.now().Unix(),
		}
		if err := m.store.putLayer(rec); err != nil {
			return nil, fmt.Errorf("failed to recover layer metadata %s: %w", layerKey, err)
		}
		logrus.Infof("OCI layer cache recovered: digest=%s path=%s size_bytes=%d cost=%s", layerKey, layerPath, size, time.Since(start))
		return rec, nil
	}
	logrus.Infof("OCI layer cache miss: digest=%s action=download_extract", layerKey)

	tmpDir := filepath.Join(layerRoot, fmt.Sprintf("tmp-%d", m.now().UnixNano()))
	if err := os.MkdirAll(tmpDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create temp layer dir %s: %w", tmpDir, err)
	}
	defer os.RemoveAll(tmpDir)

	rc, err := layer.Uncompressed()
	if err != nil {
		logrus.Warnf("OCI layer download failed: digest=%s cost=%s err=%v", layerKey, time.Since(start), err)
		return nil, fmt.Errorf("failed to open uncompressed layer %s: %w", layerKey, err)
	}
	defer rc.Close()
	// Closing the body interrupts a blocked download. Wait for the worker below
	// before rolling back any references or its temporary extraction directory.
	stopClose := context.AfterFunc(ctx, func() { _ = rc.Close() })
	defer stopClose()

	idx := newDirectoryIndex()
	size, err := unpackLayer(ctx, &contextReader{ctx: ctx, reader: rc}, tmpDir, idx)
	if err != nil {
		logrus.Warnf("OCI layer extract failed: digest=%s tmp_dir=%s cost=%s err=%v", layerKey, tmpDir, time.Since(start), err)
		return nil, fmt.Errorf("failed to extract layer %s: %w", layerKey, err)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(layerRoot, 0755); err != nil {
		return nil, fmt.Errorf("failed to create layer root %s: %w", layerRoot, err)
	}
	// Invalidate the old publication before removing any bytes. A transient
	// index read error may have made an otherwise valid tree look stale.
	if err := os.Remove(filepath.Join(layerRoot, directoryIndexName)); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("invalidate directory index for %s: %w", layerKey, err)
	}
	if err := os.RemoveAll(layerPath); err != nil {
		return nil, fmt.Errorf("failed to cleanup old layer path %s: %w", layerPath, err)
	}
	// The fs rename publishes the tree only after its index is complete.
	if err := idx.save(layerRoot); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpDir, layerPath); err != nil {
		return nil, fmt.Errorf("failed to place extracted layer %s: %w", layerKey, err)
	}

	rec = &LayerRecord{
		Digest:        layerKey,
		Path:          layerPath,
		SizeBytes:     size,
		RefCount:      1,
		RefZeroAtUnix: 0,
		LastUsedUnix:  m.now().Unix(),
	}
	if err := m.store.putLayer(rec); err != nil {
		return nil, fmt.Errorf("failed to persist layer metadata %s: %w", layerKey, err)
	}
	logrus.Infof("OCI layer download/extract success: digest=%s path=%s size_bytes=%d cost=%s", layerKey, layerPath, size, time.Since(start))
	return rec, nil
}

func resolveImageLayerDiffIDs(img v1.Image, layers []v1.Layer) ([]v1.Hash, error) {
	cfg, err := img.ConfigFile()
	if err == nil {
		if len(cfg.RootFS.DiffIDs) != len(layers) {
			return nil, fmt.Errorf("image config diff_ids length %d does not match layer count %d", len(cfg.RootFS.DiffIDs), len(layers))
		}
		diffIDs := make([]v1.Hash, len(cfg.RootFS.DiffIDs))
		copy(diffIDs, cfg.RootFS.DiffIDs)
		return diffIDs, nil
	}

	diffIDs := make([]v1.Hash, len(layers))
	for i, layer := range layers {
		diffID, diffErr := layer.DiffID()
		if diffErr != nil {
			return nil, fmt.Errorf("failed to resolve diffID for layer %d: %w", i, diffErr)
		}
		diffIDs[i] = diffID
	}
	return diffIDs, nil
}

func buildChainIDs(diffIDs []v1.Hash) ([]chainID, error) {
	if len(diffIDs) == 0 {
		return nil, fmt.Errorf("diffIDs is empty")
	}

	chainIDs := make([]chainID, len(diffIDs))
	parent := ""
	for i, diffID := range diffIDs {
		if diffID.String() == "" {
			return nil, fmt.Errorf("diffID at index %d is empty", i)
		}
		if parent == "" {
			parent = diffID.String()
		} else {
			sum := sha256.Sum256([]byte(parent + " " + diffID.String()))
			parent = "sha256:" + hex.EncodeToString(sum[:])
		}
		chainIDs[i] = chainID(parent)
	}
	return chainIDs, nil
}

func (m *Manager) getOrCreateChainLowerDir(ctx context.Context, key lowerdirKey, build func(string) error) (string, error) {
	chainID := string(key)
	unlock, err := m.acquireKeyLock(ctx, m.chainLocks, chainID)
	if err != nil {
		return "", err
	}
	defer unlock()

	record, err := m.store.getChain(chainID)
	if err != nil {
		return "", fmt.Errorf("failed to query chain metadata %s: %w", chainID, err)
	}
	if record != nil && record.Path != "" && pathExists(record.Path) {
		record, err = m.store.incrementChainRef(chainID, m.now().Unix())
		if err != nil {
			return "", fmt.Errorf("failed to reserve chain metadata %s: %w", chainID, err)
		}
		return record.Path, nil
	}

	// A missing path cannot be republished while a mount or an in-flight
	// reservation still refers to the previous tree.
	if record != nil && record.RefCount > 0 {
		return "", fmt.Errorf("missing OCI lowerdir %s still has %d references", chainID, record.RefCount)
	}
	chainDir, err := m.store.getOrCreateChainDir(chainID)
	if err != nil {
		return "", fmt.Errorf("failed to allocate lowerdir for chain %s: %w", chainID, err)
	}
	targetPath := filepath.Join(m.chainsDir, chainDir, "fs")
	// A complete tree may have been renamed before the Bolt write.
	if _, err := os.Stat(targetPath); os.IsNotExist(err) {
		if err := m.publishLowerDir(ctx, targetPath, build); err != nil {
			return "", fmt.Errorf("failed to build lowerdir %s: %w", chainID, err)
		}
	} else if err != nil {
		return "", fmt.Errorf("stat lowerdir %s: %w", chainID, err)
	}
	record = &ChainRecord{
		ChainID:      chainID,
		Path:         targetPath,
		RefCount:     1,
		LastUsedUnix: m.now().Unix(),
	}
	if err := m.store.putChain(record); err != nil {
		return "", fmt.Errorf("failed to persist chain metadata %s: %w", chainID, err)
	}
	return targetPath, nil
}

func (m *Manager) materializeChainLowerDir(ctx context.Context, sourcePath string, targetPath string) error {
	return m.publishLowerDir(ctx, targetPath, func(tmp string) error { return copyLayerTree(ctx, sourcePath, tmp) })
}

func (m *Manager) publishLowerDir(ctx context.Context, targetPath string, build func(string) error) error {
	parentDir := filepath.Dir(targetPath)
	tmpDir := filepath.Join(parentDir, fmt.Sprintf("tmp-%d", m.now().UnixNano()))

	if err := os.MkdirAll(parentDir, 0755); err != nil {
		return fmt.Errorf("failed to create chain lowerdir parent %s: %w", parentDir, err)
	}
	if err := os.RemoveAll(tmpDir); err != nil {
		return fmt.Errorf("failed to cleanup chain lowerdir temp dir %s: %w", tmpDir, err)
	}
	defer os.RemoveAll(tmpDir)
	if err := build(tmpDir); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(tmpDir, targetPath); err != nil {
		return fmt.Errorf("failed to place chain lowerdir at %s: %w", targetPath, err)
	}
	return nil
}

type layerFileID struct {
	device uint64
	inode  uint64
}

func copyLayerTree(ctx context.Context, sourceRoot string, targetRoot string) error {
	return copyLayerDirectory(ctx, sourceRoot, targetRoot, make(map[layerFileID]string))
}

func copyLayerDirectory(ctx context.Context, sourceRoot string, targetRoot string, links map[layerFileID]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Lstat(sourceRoot)
	if err != nil {
		return fmt.Errorf("failed to stat source lowerdir %s: %w", sourceRoot, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("source lowerdir %s is not a directory", sourceRoot)
	}
	if err := os.MkdirAll(targetRoot, 0700); err != nil {
		return fmt.Errorf("failed to create target lowerdir root %s: %w", targetRoot, err)
	}

	entries, err := os.ReadDir(sourceRoot)
	if err != nil {
		return fmt.Errorf("failed to read source lowerdir %s: %w", sourceRoot, err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		sourcePath := filepath.Join(sourceRoot, entry.Name())
		targetPath := filepath.Join(targetRoot, entry.Name())

		entryInfo, err := os.Lstat(sourcePath)
		if err != nil {
			return fmt.Errorf("failed to stat source entry %s: %w", sourcePath, err)
		}

		if entryInfo.IsDir() {
			if err := copyLayerDirectory(ctx, sourcePath, targetPath, links); err != nil {
				return err
			}
		} else if err := copyLayerEntry(ctx, sourcePath, targetPath, entryInfo, links); err != nil {
			return err
		}
	}

	return copyLayerMetadata(sourceRoot, targetRoot, info)
}

func copyLayerEntry(ctx context.Context, sourcePath, targetPath string, info os.FileInfo, links map[layerFileID]string) error {
	stat, known := info.Sys().(*syscall.Stat_t)
	if known && stat.Nlink > 1 {
		key := layerFileID{device: uint64(stat.Dev), inode: uint64(stat.Ino)}
		if first, ok := links[key]; ok {
			if err := os.Link(first, targetPath); err != nil {
				return fmt.Errorf("link layer file %s to %s: %w", targetPath, first, err)
			}
			return nil
		}
		// Never link back to the source, even for FIFOs and whiteouts.
		links[key] = targetPath
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(sourcePath)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, targetPath); err != nil {
			return err
		}
		return copyOwnership(targetPath, info)
	case info.Mode().IsRegular():
		if err := copyLayerFile(ctx, sourcePath, targetPath); err != nil {
			return err
		}
	case known && info.Mode()&(os.ModeNamedPipe|os.ModeDevice) != 0:
		if err := syscall.Mknod(targetPath, uint32(stat.Mode), int(stat.Rdev)); err != nil {
			return fmt.Errorf("copy special node %s: %w", targetPath, err)
		}
	default:
		return fmt.Errorf("unsupported layer entry %s (%v)", sourcePath, info.Mode())
	}
	return copyLayerMetadata(sourcePath, targetPath, info)
}

func copyLayerFile(ctx context.Context, sourcePath, targetPath string) error {
	source, err := os.Open(sourcePath)
	if err != nil {
		return fmt.Errorf("open layer file %s: %w", sourcePath, err)
	}
	defer source.Close()
	target, err := os.OpenFile(targetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create chain file %s: %w", targetPath, err)
	}
	copyErr := copyLayerFileContents(ctx, target, source)
	if err := errors.Join(copyErr, target.Close()); err != nil {
		return fmt.Errorf("copy layer file %s to %s: %w", sourcePath, targetPath, err)
	}
	return nil
}

func copyLayerMetadata(sourcePath string, targetPath string, info os.FileInfo) error {
	if err := copyOwnership(targetPath, info); err != nil {
		return err
	}
	if err := os.Chmod(targetPath, layerMode(info.Mode())); err != nil {
		return fmt.Errorf("failed to copy mode for %s: %w", targetPath, err)
	}
	if err := copyTimes(targetPath, info); err != nil {
		return err
	}
	return copyXattrs(sourcePath, targetPath)
}

func copyOwnership(targetPath string, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if err := os.Lchown(targetPath, int(stat.Uid), int(stat.Gid)); err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			var errno syscall.Errno
			if errors.As(pathErr.Err, &errno) && (errno == syscall.EPERM || errno == syscall.EINVAL) {
				return nil
			}
		}
		return fmt.Errorf("failed to copy ownership for %s: %w", targetPath, err)
	}
	return nil
}

func copyTimes(targetPath string, info os.FileInfo) error {
	mtime := info.ModTime()
	if err := os.Chtimes(targetPath, mtime, mtime); err != nil {
		return fmt.Errorf("failed to copy times for %s: %w", targetPath, err)
	}
	return nil
}

func copyXattrs(sourcePath string, targetPath string) error {
	names, err := listXattrs(sourcePath)
	if err != nil {
		if isIgnorableXattrErr(err) {
			return nil
		}
		return fmt.Errorf("failed to list xattrs for %s: %w", sourcePath, err)
	}
	for _, name := range names {
		value, err := getXattr(sourcePath, name)
		if err != nil {
			if isIgnorableXattrErr(err) {
				continue
			}
			return fmt.Errorf("failed to read xattr %s on %s: %w", name, sourcePath, err)
		}
		if err := unix.Setxattr(targetPath, name, value, 0); err != nil && !isIgnorableXattrErr(err) {
			return fmt.Errorf("failed to copy xattr %s to %s: %w", name, targetPath, err)
		}
	}
	return nil
}

func listXattrs(path string) ([]string, error) {
	size, err := unix.Listxattr(path, nil)
	if err != nil {
		return nil, err
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	size, err = unix.Listxattr(path, buf)
	if err != nil {
		return nil, err
	}
	return splitNullTerminated(buf[:size]), nil
}

func getXattr(path string, name string) ([]byte, error) {
	size, err := unix.Getxattr(path, name, nil)
	if err != nil {
		return nil, err
	}
	if size == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, size)
	readSize, err := unix.Getxattr(path, name, buf)
	if err != nil {
		return nil, err
	}
	return buf[:readSize], nil
}

func splitNullTerminated(buf []byte) []string {
	if len(buf) == 0 {
		return nil
	}
	names := make([]string, 0, 4)
	start := 0
	for i, b := range buf {
		if b != 0 {
			continue
		}
		if i > start {
			names = append(names, string(buf[start:i]))
		}
		start = i + 1
	}
	if start < len(buf) {
		names = append(names, string(buf[start:]))
	}
	return names
}

func isIgnorableXattrErr(err error) bool {
	return errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.ENODATA)
}

func extractLayerTar(r io.Reader, dst string) (int64, error) {
	return unpackLayer(context.Background(), r, dst, newDirectoryIndex())
}

func unpackLayer(ctx context.Context, r io.Reader, dst string, idx *directoryIndex) (int64, error) {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	headers := make(map[string]*tar.Header)
	whiteouts := make(layerWhiteouts)
	ensureParent := func(name string) error {
		dir := filepath.Dir(name)
		if dir == "." {
			return nil
		}
		for parent := dir; parent != "." && headers[parent] == nil && !idx.implicit[parent]; parent = filepath.Dir(parent) {
			idx.implicit[parent] = true
		}
		return root.MkdirAll(dir, 0755)
	}
	idx.implicit["."] = true
	tr := tar.NewReader(r)
	var totalSize int64

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("failed to read tar stream: %w", err)
		}

		relPath, err := cleanArchivePath(hdr.Name)
		if err != nil {
			return 0, err
		}
		if relPath == "" {
			if hdr.Typeflag != tar.TypeDir {
				continue
			}
			relPath = "."
		}
		if strings.HasPrefix(filepath.Base(relPath), ".wh.") {
			if err := whiteouts.add(relPath); err != nil {
				return 0, err
			}
			continue
		}
		if err := ensureParent(relPath); err != nil {
			return 0, err
		}
		target := filepath.Join(dst, relPath)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return 0, fmt.Errorf("failed to create dir %s: %w", target, err)
			}
			delete(idx.implicit, relPath)
			headers[relPath] = &tar.Header{Typeflag: tar.TypeDir, Mode: hdr.Mode, Uid: hdr.Uid, Gid: hdr.Gid, AccessTime: hdr.AccessTime, ModTime: hdr.ModTime}
			continue
		case tar.TypeReg, tar.TypeRegA:
			if err := os.RemoveAll(target); err != nil {
				return 0, fmt.Errorf("failed to replace file %s: %w", target, err)
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_RDWR|os.O_TRUNC, os.FileMode(hdr.Mode))
			if err != nil {
				return 0, fmt.Errorf("failed to create file %s: %w", target, err)
			}
			n, copyErr := io.Copy(f, tr)
			closeErr := f.Close()
			totalSize += n
			if copyErr != nil {
				return 0, fmt.Errorf("failed to write file %s: %w", target, copyErr)
			}
			if closeErr != nil {
				return 0, fmt.Errorf("failed to close file %s: %w", target, closeErr)
			}
		case tar.TypeSymlink:
			if err := os.RemoveAll(target); err != nil {
				return 0, fmt.Errorf("failed to replace symlink %s: %w", target, err)
			}
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return 0, fmt.Errorf("failed to create symlink %s -> %s: %w", target, hdr.Linkname, err)
			}
		case tar.TypeLink:
			linkTarget, err := cleanArchivePath(hdr.Linkname)
			if err != nil {
				return 0, fmt.Errorf("invalid hardlink target %s: %w", hdr.Linkname, err)
			}
			if linkTarget == "" {
				return 0, fmt.Errorf("invalid hardlink target %s", hdr.Linkname)
			}
			// Resolve both names under the layer root, including symlinks
			// in the source's parent directories.
			if err := root.RemoveAll(relPath); err != nil {
				return 0, fmt.Errorf("failed to replace hardlink %s: %w", relPath, err)
			}
			if err := root.Link(linkTarget, relPath); err != nil {
				return 0, fmt.Errorf("failed to create hardlink %s -> %s: %w", relPath, linkTarget, err)
			}
			// A link header only adds a name. Its (often zero) mode must
			// not overwrite the metadata of the shared inode.
			continue
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			if err := os.RemoveAll(target); err != nil {
				return 0, fmt.Errorf("failed to replace special file %s: %w", target, err)
			}
			if err := createSpecialNode(target, hdr); err != nil {
				return 0, err
			}
		case tar.TypeXGlobalHeader, tar.TypeXHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		default:
			return 0, fmt.Errorf("unsupported tar entry type %d for %s", hdr.Typeflag, hdr.Name)
		}

		if err := applyMetadata(root, relPath, hdr); err != nil {
			return 0, err
		}
	}

	// Apply only to lower layers. Creating parents for redundant markers
	// would resurrect a deleted directory even without a replacement.
	for target, marker := range whiteouts {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		deleted, opaque := whiteouts.ancestors(target)
		if deleted {
			continue
		}
		masked, err := whiteoutParentMasked(root, marker)
		if err != nil {
			return 0, err
		}
		if masked {
			continue
		}
		if err := ensureParent(marker); err != nil {
			return 0, err
		}
		if opaque {
			// Preserve this layer's implicit parent directories. The
			// ancestor already hides everything below them.
			continue
		}
		if err := applyOCIWhiteout(root, target, filepath.Base(marker) == opaqueMarker, idx); err != nil {
			return 0, err
		}
	}
	return totalSize, finishDirectories(ctx, root, headers)
}

func createSpecialNode(target string, hdr *tar.Header) error {
	mode := uint32(hdr.Mode)
	switch hdr.Typeflag {
	case tar.TypeChar:
		mode |= syscall.S_IFCHR
	case tar.TypeBlock:
		mode |= syscall.S_IFBLK
	case tar.TypeFifo:
		mode |= syscall.S_IFIFO
	default:
		return nil
	}

	if err := syscall.Mknod(target, mode, 0); err != nil {
		// Non-root fallback: keep an empty regular file so extraction continues.
		f, createErr := os.OpenFile(target, os.O_CREATE|os.O_RDWR|os.O_TRUNC, os.FileMode(hdr.Mode))
		if createErr != nil {
			return fmt.Errorf("failed to create special node %s: %w", target, err)
		}
		_ = f.Close()
	}

	return nil
}

// Preserve directory inheritance and sticky semantics. Keep the existing
// policy of not installing set-ID executables in the host image cache.
func layerMode(mode os.FileMode) os.FileMode {
	mask := os.ModePerm | os.ModeSticky
	if mode.IsDir() {
		mask |= os.ModeSetuid | os.ModeSetgid
	}
	return mode & mask
}

func applyMetadata(root *os.Root, target string, hdr *tar.Header) error {
	// Ownership changes can clear special bits. Apply the final mode last.
	if err := root.Lchown(target, hdr.Uid, hdr.Gid); err != nil && !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EINVAL) {
		return fmt.Errorf("failed to set ownership for %s: %w", target, err)
	}
	if hdr.Typeflag == tar.TypeSymlink {
		return nil
	}
	if err := root.Chmod(target, layerMode(hdr.FileInfo().Mode())); err != nil {
		return fmt.Errorf("failed to set mode for %s: %w", target, err)
	}
	if err := root.Chtimes(target, hdr.AccessTime, hdr.ModTime); err != nil {
		return fmt.Errorf("failed to set mtime for %s: %w", target, err)
	}
	return nil
}

const opaqueMarker = ".wh..wh..opq"

// layerWhiteouts maps each affected path to its marker in the archive.
type layerWhiteouts map[string]string

func (w layerWhiteouts) add(marker string) error {
	dir, base := filepath.Dir(marker), filepath.Base(marker)
	if base == opaqueMarker {
		// A sibling .wh.NAME hides the directory itself as well.
		if _, exists := w[dir]; !exists {
			w[dir] = marker
		}
		return nil
	}
	name := strings.TrimPrefix(base, ".wh.")
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid whiteout %q", marker)
	}
	w[filepath.Join(dir, name)] = marker
	return nil
}

func (w layerWhiteouts) ancestors(target string) (deleted, opaque bool) {
	for target != "." {
		target = filepath.Dir(target)
		if marker, ok := w[target]; ok {
			if filepath.Base(marker) != opaqueMarker {
				return true, false
			}
			opaque = true
		}
	}
	return false, opaque
}

// A same-layer non-directory already hides every lower entry beneath it.
// Check each component from the root before creating or indexing parents,
// so a symlink cannot redirect the marker into a different directory.
// Use the marker path because an opaque marker targets its own parent.
func whiteoutParentMasked(root *os.Root, marker string) (bool, error) {
	for i := range len(marker) {
		if marker[i] != filepath.Separator {
			continue
		}
		info, err := root.Lstat(marker[:i])
		if os.IsNotExist(err) {
			return false, nil // Missing directories can be synthesized.
		}
		if err != nil {
			return false, err
		}
		if !info.IsDir() {
			return true, nil
		}
	}
	return false, nil
}

func applyOCIWhiteout(root *os.Root, target string, opaque bool, idx *directoryIndex) error {
	if opaque {
		// Only the children are hidden. The parent can inherit metadata.
		return markOpaque(root, target, idx)
	}
	info, err := root.Lstat(target)
	if err == nil {
		if !info.IsDir() {
			return nil // The replacement already masks the lower entry.
		}
		// A recreated directory must hide the old children and must not
		// inherit the deleted directory's own attributes.
		delete(idx.implicit, target)
		return markOpaque(root, target, idx)
	}
	if !os.IsNotExist(err) {
		return err
	}

	idx.hasWhiteout = true
	whiteoutTarget := filepath.Join(root.Name(), target)
	if err := syscall.Mknod(whiteoutTarget, syscall.S_IFCHR|0600, 0); err != nil {
		return createFileWhiteout(root, target)
	}
	return markWhiteoutParent(root, target)
}

// A directory present in only one lowerdir can use passthrough readdir.
// OverlayFS treats an empty origin as "copied up, origin unknown" and
// filters its whiteouts even when the directory is not merged.
func markWhiteoutParent(root *os.Root, target string) error {
	dir := filepath.Dir(target)
	if dir == "." {
		return nil // The mount always merges roots for a whiteout layer.
	}
	_, err := setOverlayXattr(filepath.Join(root.Name(), dir), "origin", nil)
	return err
}

func createFileWhiteout(root *os.Root, target string) error {
	f, err := root.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create whiteout file %s: %w", target, err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	path := filepath.Join(root.Name(), target)
	prefix, err := setOverlayXattr(path, "whiteout", []byte("y"))
	if err != nil {
		return err
	}
	// The x flag tells readdir to check regular files for whiteouts. It
	// does not make the directory opaque or affect metadata inheritance.
	if err := unix.Setxattr(filepath.Dir(path), prefix+"opaque", []byte("x"), 0); err != nil {
		return fmt.Errorf("mark whiteout parent for %s: %w", target, err)
	}
	return markWhiteoutParent(root, target)
}

func markOpaque(root *os.Root, name string, idx *directoryIndex) error {
	if _, err := setOverlayXattr(filepath.Join(root.Name(), name), "opaque", []byte("y")); err != nil {
		return fmt.Errorf("mark opaque directory %s: %w", name, err)
	}
	idx.opaque[name] = true
	return nil
}

func setOverlayXattr(target, key string, value []byte) (string, error) {
	var err error
	for _, prefix := range []string{"trusted.overlay.", "user.overlay."} {
		if err = unix.Setxattr(target, prefix+key, value, 0); err == nil {
			return prefix, nil
		}
	}
	return "", fmt.Errorf("set overlay %s on %s: %w", key, target, err)
}

func cleanArchivePath(raw string) (string, error) {
	cleaned := path.Clean("/" + raw)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" || cleaned == "." {
		return "", nil
	}
	if strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return "", fmt.Errorf("invalid archive path %q", raw)
	}
	return cleaned, nil
}

func generateContainerID(imageURL string) string {
	cs := sha256.Sum256([]byte(imageURL))
	hash := hex.EncodeToString(cs[:])[:16]
	cleanName := strings.ReplaceAll(imageURL, "/", "-")
	cleanName = strings.ReplaceAll(cleanName, ":", "-")
	if len(cleanName) > 50 {
		cleanName = cleanName[:50]
	}
	return fmt.Sprintf("%s%s-%s", containerNamePrefix, cleanName, hash)
}

func reverseCopy(items []string) []string {
	out := make([]string, len(items))
	copy(out, items)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func defaultOverlayMount(target string, lowerDirs []string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("overlay mount is only supported on linux")
	}
	if len(lowerDirs) == 1 {
		source := lowerDirs[0]
		logrus.Infof(
			"OCI mount params: type=bind target=%s source=%s readonly=true",
			target,
			source,
		)
		if err := mountReadonlyBind(source, target); err != nil {
			return fmt.Errorf("readonly bind mount failed: source=%s target=%s: %w", source, target, err)
		}
	} else {
		logrus.Infof(
			"OCI overlay mount params: target=%s lowerdir_count=%d",
			target,
			len(lowerDirs),
		)
		if err := mountReadonlyOverlay(target, lowerDirs); err != nil {
			return fmt.Errorf("overlay mount failed at %s: %w", target, err)
		}
	}
	mounts, _, err := readManagedMounts(filepath.Dir(target))
	if err != nil {
		return fmt.Errorf("read OCI mount at %s: %w", target, err)
	}
	return verifyOCIMountLayers(mounts[filepath.Clean(target)], target, lowerDirs)
}

var overlayPathEscape = strings.NewReplacer(`\`, `\\`, `:`, `\:`, `,`, `\,`)

func buildOverlayMountData(lowerDirs []string) (string, error) {
	if len(lowerDirs) == 0 {
		return "", fmt.Errorf("lowerDirs is empty")
	}
	var opts strings.Builder
	opts.WriteString("lowerdir=")
	for i, dir := range lowerDirs {
		if dir == "" || strings.ContainsRune(dir, 0) {
			return "", fmt.Errorf("invalid OCI overlay lowerdir at layer %d", i+1)
		}
		if i > 0 {
			opts.WriteByte(':')
		}
		overlayPathEscape.WriteString(&opts, dir)
	}
	return opts.String(), nil
}

var (
	mountInfoEscape          = strings.NewReplacer(`\`, `\134`, ",", `\054`, " ", `\040`, "\t", `\011`, "\n", `\012`)
	mountInfoEscapeWithColon = strings.NewReplacer(`\`, `\134`, ",", `\054`, " ", `\040`, "\t", `\011`, "\n", `\012`, ":", `\072`)
)

func verifyOCIMountLayers(info *mountinfo.Info, target string, lowerDirs []string) error {
	if info == nil {
		return fmt.Errorf("expected one OCI mount at %s", target)
	}
	switch len(lowerDirs) {
	case 0:
		// Historical records can omit lowerdirs. The caller verifies that
		// exactly one mount exists and retains its existing ownership.
		return nil
	case 1:
		// Bind-remount changes the mount flags, but leaves the underlying
		// superblock writable. VFSOptions describes that superblock.
		mode, _, _ := strings.Cut(info.Options, ",")
		if mode != "ro" {
			return fmt.Errorf("OCI bind mount at %s is not read-only", target)
		}
		return nil
	default:
		return verifyOverlayMount(info, target, lowerDirs)
	}
}

func verifyOverlayMount(info *mountinfo.Info, target string, lowerDirs []string) error {
	if info == nil || info.FSType != "overlay" || info.Root != "/" {
		return fmt.Errorf("expected one overlay filesystem root at %s", target)
	}
	options := strings.Split(info.VFSOptions, ",")
	if len(options) == 0 || options[0] != "ro" {
		return fmt.Errorf("OCI overlay at %s is not read-only", target)
	}
	legacyData, err := buildOverlayMountData(lowerDirs)
	if err != nil {
		return err
	}
	legacy, structured := false, 0
	badLayers := fmt.Errorf("OCI overlay at %s does not contain the expected %d lowerdirs in order", target, len(lowerDirs))
	for _, option := range options[1:] {
		key, value, _ := strings.Cut(option, "=")
		switch key {
		case "lowerdir":
			if legacy || structured > 0 || value != mountInfoEscape.Replace(strings.TrimPrefix(legacyData, "lowerdir=")) {
				return badLayers
			}
			legacy = true
		case "lowerdir+":
			if legacy || structured >= len(lowerDirs) {
				return badLayers
			}
			dir := lowerDirs[structured]
			if value != mountInfoEscape.Replace(dir) && value != mountInfoEscapeWithColon.Replace(dir) {
				return badLayers
			}
			structured++
		case "datadir+", "upperdir", "workdir":
			return badLayers
		}
	}
	if !legacy && structured != len(lowerDirs) {
		return badLayers
	}
	return nil
}

func defaultOverlayUnmount(target string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("overlay unmount is only supported on linux")
	}
	if err := unmountOverlay(target); err != nil {
		return fmt.Errorf("overlay unmount failed: target=%s: %w", target, err)
	}
	return nil
}

func readManagedMounts(mountsDir string) (map[string]*mountinfo.Info, bool, error) {
	if runtime.GOOS != "linux" {
		return nil, false, nil
	}

	resolved, err := absoluteMountPath(mountsDir)
	if err != nil {
		return nil, true, err
	}
	mountsRoot := strings.TrimRight(resolved, string(os.PathSeparator)) + string(os.PathSeparator)
	mountsInfo, err := mountinfo.GetMounts(func(info *mountinfo.Info) (skip, stop bool) {
		cleanMP := filepath.Clean(info.Mountpoint)
		return !strings.HasPrefix(cleanMP, mountsRoot), false
	})
	if err != nil {
		return nil, true, err
	}

	mounts := make(map[string]*mountinfo.Info, len(mountsInfo))
	for _, info := range mountsInfo {
		mountPoint := filepath.Join(mountsDir, strings.TrimPrefix(filepath.Clean(info.Mountpoint), mountsRoot))
		if _, exists := mounts[mountPoint]; exists {
			// An exact match must identify a single mount at this target.
			mounts[mountPoint] = nil
			continue
		}
		mounts[mountPoint] = info
	}
	return mounts, true, nil
}

func absoluteMountPath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func (m *Manager) readVerifiedMount(imageURL string) (*OciMountRecord, error) {
	rec, err := m.store.getMount(imageURL)
	if err != nil {
		return nil, fmt.Errorf("read OCI mount metadata for %s: %w", imageURL, err)
	}
	if rec == nil {
		return rec, nil
	}
	mounts, check, err := m.readMnts()
	if err != nil {
		return nil, fmt.Errorf("read OCI mounts for %s: %w", imageURL, err)
	}
	if !check {
		return nil, fmt.Errorf("cannot verify OCI mount for %s without mountinfo", imageURL)
	}
	info, found := mounts[rec.MountPath]
	if !found {
		return nil, fmt.Errorf("OCI image %s is not mounted at %s", imageURL, rec.MountPath)
	}
	if info == nil {
		return nil, fmt.Errorf("cannot adopt stacked OCI mounts at %s", rec.MountPath)
	}
	if err := verifyOCIMountLayers(info, rec.MountPath, rec.LowerDirs); err != nil {
		return nil, err
	}
	return rec, nil
}

func defaultDiskUsage(p string) (float64, error) {
	return diskusage.UsedRatioByAvailable(p)
}

func (m *Manager) reconcileState() error {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.containers = make(map[string]*ContainerInfo)

	m.cleanupStaleTempDirs(m.layersDir)
	m.cleanupStaleTempDirs(m.chainsDir)

	layers, err := m.store.listLayers()
	if err != nil {
		return fmt.Errorf("failed to list layers: %w", err)
	}
	layerMap := make(map[string]*LayerRecord, len(layers))
	for _, layer := range layers {
		if layer.Path == "" || !pathExists(layer.Path) {
			if err := m.store.deleteLayer(layer.Digest); err != nil {
				return fmt.Errorf("failed to delete stale layer %s: %w", layer.Digest, err)
			}
			continue
		}
		layerMap[layer.Digest] = layer
	}
	chains, err := m.store.listChains()
	if err != nil {
		return fmt.Errorf("failed to list chains: %w", err)
	}
	chainMap := make(map[string]*ChainRecord, len(chains))
	validChainPaths := make(map[string]struct{}, len(chains))
	for _, chain := range chains {
		if chain.Path == "" || !pathExists(chain.Path) {
			if err := m.store.deleteChain(chain.ChainID); err != nil {
				return fmt.Errorf("failed to delete stale chain %s: %w", chain.ChainID, err)
			}
			continue
		}
		chainMap[chain.ChainID] = chain
		validChainPaths[filepath.Clean(chain.Path)] = struct{}{}
	}
	m.cleanupOrphanChainDirs(validChainPaths)

	managedMounts, shouldCheckMounts, err := m.readMnts()
	if err != nil {
		return fmt.Errorf("failed to read /proc/mounts: %w", err)
	}

	if err := m.recoverMountTransactions(managedMounts, shouldCheckMounts); err != nil {
		return err
	}

	mounts, err := m.store.listMounts()
	if err != nil {
		return fmt.Errorf("failed to list mounts: %w", err)
	}

	refCounts := make(map[string]int)
	chainRefCounts := make(map[string]int)
	validMountPoints := make(map[string]struct{}, len(mounts))
	for _, mount := range mounts {
		if mount.ImageURL == "" || mount.MountPath == "" || len(mount.LayerDigests) == 0 {
			_ = m.store.deleteMount(mount.ImageURL)
			continue
		}
		if shouldCheckMounts {
			if _, ok := managedMounts[mount.MountPath]; !ok {
				_ = m.store.deleteMount(mount.ImageURL)
				continue
			}
		}

		valid := true
		for _, digest := range mount.LayerDigests {
			layer, ok := layerMap[digest]
			if !ok || layer.Path == "" || !pathExists(layer.Path) {
				valid = false
				break
			}
		}
		if !valid {
			_ = m.store.deleteMount(mount.ImageURL)
			continue
		}
		if len(mount.ChainIDs) > 0 {
			validChains, err := m.validateChainIDs(mount.ChainIDs)
			if err != nil {
				return fmt.Errorf("failed to validate chain metadata for %s: %w", mount.ImageURL, err)
			}
			if !validChains {
				_ = m.store.deleteMount(mount.ImageURL)
				continue
			}
		}

		for _, digest := range mount.LayerDigests {
			refCounts[digest]++
		}
		for _, chainID := range mount.ChainIDs {
			chainRefCounts[chainID]++
		}
		validMountPoints[filepath.Clean(mount.MountPath)] = struct{}{}
		if shouldCheckMounts && managedMounts[mount.MountPath] == nil {
			logrus.Warnf("refusing to adopt stacked OCI mounts for %s at %s", mount.ImageURL, mount.MountPath)
			continue
		}
		if len(mount.LowerDirs) > 0 {
			if err := verifyOCIMountLayers(managedMounts[mount.MountPath], mount.MountPath, mount.LowerDirs); err != nil {
				// An existing sandbox can still reference this mount. Retain
				// the record and references for normal teardown.
				logrus.WithError(err).Warnf("refusing to adopt OCI mount for %s", mount.ImageURL)
				continue
			}
		}
		m.containers[mount.ImageURL] = mount.containerInfo()
	}

	if shouldCheckMounts {
		m.cleanupOrphanManagedMounts(managedMounts, validMountPoints)
	}

	for digest, layer := range layerMap {
		want := refCounts[digest]
		if layer.RefCount != want {
			layer.RefCount = want
			layer.LastUsedUnix = m.now().Unix()
			if want == 0 {
				if layer.RefZeroAtUnix == 0 {
					layer.RefZeroAtUnix = m.now().Unix()
				}
			} else {
				layer.RefZeroAtUnix = 0
			}
			if err := m.store.putLayer(layer); err != nil {
				return fmt.Errorf("failed to fix layer refcount for %s: %w", digest, err)
			}
		}
	}
	for chainID, chain := range chainMap {
		want := chainRefCounts[chainID]
		if chain.RefCount != want {
			chain.RefCount = want
			chain.LastUsedUnix = m.now().Unix()
			if want == 0 {
				if chain.RefZeroAtUnix == 0 {
					chain.RefZeroAtUnix = m.now().Unix()
				}
			} else {
				chain.RefZeroAtUnix = 0
			}
			if err := m.store.putChain(chain); err != nil {
				return fmt.Errorf("failed to fix chain refcount for %s: %w", chainID, err)
			}
		}
	}

	return nil
}

func (m *Manager) unmountManagedTarget(target string) error {
	mounts, _, err := m.readMnts()
	if err != nil {
		return fmt.Errorf("inspect OCI mount at %s: %w", target, err)
	}
	info, found := mounts[target]
	if found && info == nil {
		return fmt.Errorf("cannot unmount stacked OCI mounts at %s", target)
	}
	// EINVAL is ambiguous for a mount that is still present in the snapshot.
	// Release refs only after a successful unmount or a known absent target.
	if err := m.unmountFn(target); err != nil && (found || !isNotMountedError(err)) {
		return err
	}
	return nil
}

func (m *Manager) removeUnmountedTarget(target string) {
	// Only these directories belong to the mount. Never walk into the target
	// or its parent, which may still contain another mount.
	for _, dir := range []string{target, filepath.Dir(target)} {
		if filepath.Clean(dir) == filepath.Clean(m.mountsDir) {
			return
		}
		if err := syscall.Rmdir(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			logrus.WithError(err).Warnf("remove OCI mount directory %s", dir)
			return
		}
	}
}

func (m *Manager) discardMountTransaction(txn *OciMountTxnRecord, checkMount bool) error {
	if checkMount {
		if err := m.unmountManagedTarget(txn.MountPath); err != nil {
			return fmt.Errorf("roll back OCI mount %s: %w", txn.MountPath, err)
		}
	}
	if err := m.store.discardMountTxn(txn.ImageURL, m.now().Unix()); err != nil {
		return fmt.Errorf("discard OCI mount transaction for %s: %w", txn.ImageURL, err)
	}
	m.removeUnmountedTarget(txn.MountPath)
	return nil
}

func (m *Manager) rollbackReservedLayerRefs(digests []string) {
	for _, digest := range digests {
		if digest == "" {
			continue
		}
		if _, err := m.store.decrementLayerRef(digest, m.now().Unix()); err != nil && !errors.Is(err, ErrLayerNotFound) {
			logrus.Warnf("failed to rollback refcount for layer %s: %v", digest, err)
		}
	}
}

func (m *Manager) rollbackReservedChainRefs(chainIDs []string) {
	for _, chainID := range chainIDs {
		if chainID == "" {
			continue
		}
		if _, err := m.store.decrementChainRef(chainID, m.now().Unix()); err != nil && !errors.Is(err, ErrChainNotFound) {
			logrus.Warnf("failed to rollback refcount for chain %s: %v", chainID, err)
		}
	}
}

func (m *Manager) recoverMountTransactions(managedMounts map[string]*mountinfo.Info, shouldCheckMounts bool) error {
	txns, err := m.store.listMountTxns()
	if err != nil {
		return fmt.Errorf("failed to list mount transactions: %w", err)
	}

	for _, txn := range txns {
		if txn.ImageURL == "" || txn.MountPath == "" || len(txn.LayerDigests) == 0 {
			_ = m.store.deleteMountTxn(txn.ImageURL)
			continue
		}

		if rec, err := m.store.getMount(txn.ImageURL); err == nil && rec != nil {
			_ = m.store.deleteMountTxn(txn.ImageURL)
			continue
		}

		if shouldCheckMounts {
			if info, ok := managedMounts[txn.MountPath]; ok {
				if info == nil {
					return fmt.Errorf("cannot recover stacked OCI mounts at %s", txn.MountPath)
				}
				if err := verifyOCIMountLayers(info, txn.MountPath, txn.LowerDirs); err != nil {
					logrus.WithError(err).Warnf("discarding unpublished OCI mount for %s", txn.ImageURL)
					if err := m.unmountFn(txn.MountPath); err != nil {
						return fmt.Errorf("unmount invalid OCI transaction for %s: %w", txn.ImageURL, err)
					}
					delete(managedMounts, txn.MountPath)
					m.removeUnmountedTarget(txn.MountPath)
					if err := m.store.deleteMountTxn(txn.ImageURL); err != nil {
						return fmt.Errorf("delete invalid OCI mount transaction for %s: %w", txn.ImageURL, err)
					}
					continue
				}
				validLayers, err := m.validateLayerDigests(txn.LayerDigests)
				if err != nil {
					return fmt.Errorf("failed to validate mount transaction layers for %s: %w", txn.ImageURL, err)
				}
				if !validLayers {
					logrus.Warnf("drop mount transaction for %s: missing layer metadata/path", txn.ImageURL)
					_ = m.store.deleteMountTxn(txn.ImageURL)
					continue
				}
				if len(txn.ChainIDs) > 0 {
					validChains, err := m.validateChainIDs(txn.ChainIDs)
					if err != nil {
						return fmt.Errorf("failed to validate mount transaction chains for %s: %w", txn.ImageURL, err)
					}
					if !validChains {
						logrus.Warnf("drop mount transaction for %s: missing chain metadata/path", txn.ImageURL)
						_ = m.store.deleteMountTxn(txn.ImageURL)
						continue
					}
				}
				rec := (*OciMountRecord)(txn)
				if err := m.store.publishMount(rec); err != nil {
					return fmt.Errorf("failed to recover mount metadata for %s: %w", txn.ImageURL, err)
				}
				continue
			}
		}

		_ = m.store.deleteMountTxn(txn.ImageURL)
	}

	return nil
}

func (m *Manager) validateLayerDigests(digests []string) (bool, error) {
	for _, digest := range digests {
		layer, err := m.store.getLayer(digest)
		if err != nil {
			return false, err
		}
		if layer == nil || layer.Path == "" || !pathExists(layer.Path) {
			return false, nil
		}
	}
	return true, nil
}

func (m *Manager) validateChainIDs(chainIDs []string) (bool, error) {
	for _, chainID := range chainIDs {
		chain, err := m.store.getChain(chainID)
		if err != nil {
			return false, err
		}
		if chain == nil || chain.Path == "" || !pathExists(chain.Path) {
			return false, nil
		}
	}
	return true, nil
}

func (m *Manager) cleanupOrphanManagedMounts(managedMounts map[string]*mountinfo.Info, validMountPoints map[string]struct{}) {
	mountsRoot := filepath.Clean(m.mountsDir) + string(os.PathSeparator)
	for mountPoint, info := range managedMounts {
		cleanMP := filepath.Clean(mountPoint)
		if !strings.HasPrefix(cleanMP, mountsRoot) {
			continue
		}
		if _, ok := validMountPoints[cleanMP]; ok {
			continue
		}
		if info == nil {
			logrus.Warnf("leaving stacked orphan OCI mounts at %s", cleanMP)
			continue
		}
		if err := m.unmountFn(cleanMP); err != nil {
			logrus.Warnf("failed to cleanup orphan managed mount %s: %v", cleanMP, err)
			continue
		}
		m.removeUnmountedTarget(cleanMP)
	}
}

func (m *Manager) queueRetiredTree(path string) {
	if m.pendingRetiredTrees == nil {
		m.pendingRetiredTrees = make(map[string]struct{})
	}
	m.pendingRetiredTrees[path] = struct{}{}
}

func (m *Manager) cleanupStaleTempDirs(base string) {
	roots, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, root := range roots {
		if !root.IsDir() {
			continue
		}
		rootPath := filepath.Join(base, root.Name())
		entries, err := os.ReadDir(rootPath)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			// An index can outlive its tree after interrupted cache cleanup.
			// Keep complete trees even before their database publication.
			if base == m.layersDir && entry.Name() == directoryIndexName && entry.Type().IsRegular() {
				if _, err := os.Lstat(filepath.Join(rootPath, "fs")); os.IsNotExist(err) {
					if err := os.Remove(filepath.Join(rootPath, directoryIndexName)); err != nil {
						logrus.WithError(err).Warnf("remove orphan directory index %s", rootPath)
					}
				}
			}
			if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "tmp-") {
				continue
			}
			path := filepath.Join(rootPath, entry.Name())
			if err := m.removeAll(path); err != nil && strings.HasPrefix(entry.Name(), retiredTreePrefix) {
				logrus.WithError(err).Warnf("failed to remove retired cache tree %s", path)
				m.queueRetiredTree(path)
			}
		}
	}
}

func (m *Manager) cleanupOrphanChainDirs(validChainPaths map[string]struct{}) {
	chainRoots, err := os.ReadDir(m.chainsDir)
	if err != nil {
		return
	}
	for _, chainRoot := range chainRoots {
		if !chainRoot.IsDir() {
			continue
		}
		chainPath := filepath.Join(m.chainsDir, chainRoot.Name(), "fs")
		if _, ok := validChainPaths[filepath.Clean(chainPath)]; ok {
			continue
		}
		if err := m.removeCachedTree(chainPath); err != nil {
			logrus.WithError(err).Warnf("failed to remove orphan lowerdir %s", chainPath)
		}
	}
}

// acquireKeyLock makes contention cancellable without tying a shared image or
// layer to any other consumer's context. The current owner finishes its own
// rollback before the next consumer enters.
func (m *Manager) acquireKeyLock(ctx context.Context, locks map[string]*imageLockEntry, key string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mutex.Lock()
	entry, ok := locks[key]
	if !ok {
		entry = &imageLockEntry{gate: make(chan struct{}, 1)}
		locks[key] = entry
	}
	entry.refs++
	m.mutex.Unlock()
	dropRef := func() {
		m.mutex.Lock()
		defer m.mutex.Unlock()
		entry.refs--
		if entry.refs == 0 {
			delete(locks, key)
		}
	}
	select {
	case <-ctx.Done():
		dropRef()
		return nil, ctx.Err()
	case entry.gate <- struct{}{}:
	}
	release := func() { <-entry.gate; dropRef() }
	if err := ctx.Err(); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func (m *Manager) acquireImageLock(imageURL string) func() {
	unlock, _ := m.acquireImageLockWithContext(context.Background(), imageURL)
	return unlock
}

func (m *Manager) acquireImageLockWithContext(ctx context.Context, imageURL string) (func(), error) {
	return m.acquireKeyLock(ctx, m.imageLocks, imageURL)
}

func (m *Manager) acquireLayerLock(layerDigest string) func() {
	unlock, _ := m.acquireLayerLockWithContext(context.Background(), layerDigest)
	return unlock
}

func (m *Manager) acquireLayerLockWithContext(ctx context.Context, digest string) (func(), error) {
	return m.acquireKeyLock(ctx, m.layerLocks, digest)
}

func (m *Manager) acquireChainLock(chainID string) func() {
	unlock, _ := m.acquireKeyLock(context.Background(), m.chainLocks, chainID)
	return unlock
}

// contextReader also bounds local extraction after the network body is cached.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func (m *Manager) getContainer(imageURL string) *ContainerInfo {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	info, exists := m.containers[imageURL]
	if !exists {
		return nil
	}
	result := *info
	result.LayerDigests = append([]string(nil), info.LayerDigests...)
	result.ChainIDs = append([]string(nil), info.ChainIDs...)
	result.LowerDirs = append([]string(nil), info.LowerDirs...)
	result.Env = append([]string(nil), info.Env...)
	result.ImageProcess = imageconfig.Clone(info.ImageProcess)
	return &result
}

func (m *Manager) setContainer(imageURL string, info *ContainerInfo) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.containers[imageURL] = info
}

func (m *Manager) deleteContainer(imageURL string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	delete(m.containers, imageURL)
}

func (m *Manager) gcLayersByDiskPressure() error {
	m.mutex.Lock()
	root := m.root
	diskUsage := m.diskUsage
	m.mutex.Unlock()

	usage, err := diskUsage(root)
	if err != nil {
		return fmt.Errorf("failed to read disk usage: %w", err)
	}
	if usage < diskUsageGCStart {
		return nil
	}
	startUsage := usage

	candidates, err := m.snapshotUnusedLayerCandidates()
	if err != nil {
		return err
	}
	if len(candidates) == 0 {
		logrus.Infof("OCI GC (disk pressure): usage=%.4f >= %.2f but no unreferenced layers", usage, diskUsageGCStart)
		return nil
	}
	logrus.Infof("OCI GC (disk pressure) started: usage=%.4f target<=%.2f candidates=%d", usage, diskUsageGCStop, len(candidates))

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].LastUsedUnix < candidates[j].LastUsedUnix
	})

	removed := 0
	for _, layer := range candidates {
		deleted, err := m.tryDeleteLayerCandidate(layer, time.Time{}, 0, false, "during GC")
		if err != nil {
			return err
		}
		if deleted {
			removed++
		}

		usage, err = diskUsage(root)
		if err != nil {
			return fmt.Errorf("failed to refresh disk usage: %w", err)
		}
		if usage <= diskUsageGCStop {
			break
		}
	}
	logrus.Infof("OCI GC (disk pressure) finished: start_usage=%.4f end_usage=%.4f removed=%d", startUsage, usage, removed)

	return nil
}

func (m *Manager) gcChainsByDiskPressure() error {
	m.mutex.Lock()
	root := m.root
	diskUsage := m.diskUsage
	m.mutex.Unlock()

	usage, err := diskUsage(root)
	if err != nil {
		return fmt.Errorf("failed to read disk usage: %w", err)
	}
	if usage < diskUsageGCStart {
		return nil
	}
	startUsage := usage

	candidates, err := m.snapshotUnusedChainCandidates()
	if err != nil {
		return err
	}
	if len(candidates) == 0 {
		logrus.Infof("OCI chain GC (disk pressure): usage=%.4f >= %.2f but no unreferenced lowerdirs", usage, diskUsageGCStart)
		return nil
	}
	logrus.Infof("OCI chain GC (disk pressure) started: usage=%.4f target<=%.2f candidates=%d", usage, diskUsageGCStop, len(candidates))

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].LastUsedUnix < candidates[j].LastUsedUnix
	})

	removed := 0
	for _, chain := range candidates {
		deleted, err := m.tryDeleteChainCandidate(chain, time.Time{}, 0, false, "during GC")
		if err != nil {
			return err
		}
		if deleted {
			removed++
		}

		usage, err = diskUsage(root)
		if err != nil {
			return fmt.Errorf("failed to refresh disk usage: %w", err)
		}
		if usage <= diskUsageGCStop {
			break
		}
	}
	logrus.Infof("OCI chain GC (disk pressure) finished: start_usage=%.4f end_usage=%.4f removed=%d", startUsage, usage, removed)

	return nil
}

func (m *Manager) gcLayersByTTL() error {
	m.mutex.Lock()
	ttl := m.layerTTL
	now := m.now()
	m.mutex.Unlock()

	if ttl <= 0 {
		return nil
	}

	candidates, err := m.snapshotExpiredLayerCandidates(now, ttl)
	if err != nil {
		return err
	}

	removed := 0
	for _, layer := range candidates {
		deleted, err := m.tryDeleteLayerCandidate(layer, now, ttl, true, "during TTL GC")
		if err != nil {
			return err
		}
		if deleted {
			removed++
		}
	}
	if removed > 0 {
		logrus.Infof("OCI GC (ttl) finished: ttl=%s removed=%d", ttl, removed)
	}

	return nil
}

func (m *Manager) gcChainsByTTL() error {
	m.mutex.Lock()
	ttl := m.layerTTL
	now := m.now()
	m.mutex.Unlock()

	if ttl <= 0 {
		return nil
	}

	candidates, err := m.snapshotExpiredChainCandidates(now, ttl)
	if err != nil {
		return err
	}

	removed := 0
	for _, chain := range candidates {
		deleted, err := m.tryDeleteChainCandidate(chain, now, ttl, true, "during TTL GC")
		if err != nil {
			return err
		}
		if deleted {
			removed++
		}
	}
	if removed > 0 {
		logrus.Infof("OCI chain GC (ttl) finished: ttl=%s removed=%d", ttl, removed)
	}

	return nil
}

func (m *Manager) snapshotUnusedLayerCandidates() ([]*LayerRecord, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	layers, err := m.store.listLayers()
	if err != nil {
		return nil, fmt.Errorf("failed to list layers: %w", err)
	}

	candidates := make([]*LayerRecord, 0, len(layers))
	for _, layer := range layers {
		if layer.RefCount == 0 {
			candidates = append(candidates, layer)
		}
	}
	return candidates, nil
}

func (m *Manager) snapshotUnusedChainCandidates() ([]*ChainRecord, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	chains, err := m.store.listChains()
	if err != nil {
		return nil, fmt.Errorf("failed to list chains: %w", err)
	}

	candidates := make([]*ChainRecord, 0, len(chains))
	for _, chain := range chains {
		if chain.RefCount == 0 {
			candidates = append(candidates, chain)
		}
	}
	return candidates, nil
}

func (m *Manager) snapshotExpiredLayerCandidates(now time.Time, ttl time.Duration) ([]*LayerRecord, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	layers, err := m.store.listLayers()
	if err != nil {
		return nil, fmt.Errorf("failed to list layers: %w", err)
	}

	candidates := make([]*LayerRecord, 0, len(layers))
	for _, layer := range layers {
		if layer.RefCount != 0 || layer.RefZeroAtUnix == 0 {
			continue
		}
		if now.Sub(time.Unix(layer.RefZeroAtUnix, 0)) < ttl {
			continue
		}
		candidates = append(candidates, layer)
	}
	return candidates, nil
}

func (m *Manager) snapshotExpiredChainCandidates(now time.Time, ttl time.Duration) ([]*ChainRecord, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	chains, err := m.store.listChains()
	if err != nil {
		return nil, fmt.Errorf("failed to list chains: %w", err)
	}

	candidates := make([]*ChainRecord, 0, len(chains))
	for _, chain := range chains {
		if chain.RefCount != 0 || chain.RefZeroAtUnix == 0 {
			continue
		}
		if now.Sub(time.Unix(chain.RefZeroAtUnix, 0)) < ttl {
			continue
		}
		candidates = append(candidates, chain)
	}
	return candidates, nil
}

// Recovery treats an existing fs as a complete tree. Retire it in one
// rename before recursive deletion so a restart can discard any tmp-*
// remnants. Call only during startup or under the layer or chain lock.
func (m *Manager) removeCachedTree(path string) error {
	if path == "" {
		return nil
	}
	parent := filepath.Dir(path)
	retired := filepath.Join(parent, fmt.Sprintf("%s%d", retiredTreePrefix, m.now().UnixNano()))
	renameErr := os.Rename(path, retired)
	if renameErr != nil && !os.IsNotExist(renameErr) {
		return renameErr
	}
	if err := m.removeAll(parent); err != nil {
		if renameErr == nil {
			m.queueRetiredTree(retired)
		}
		return err
	}
	return nil
}

func (m *Manager) tryDeleteLayerCandidate(candidate *LayerRecord, now time.Time, ttl time.Duration, requireExpiry bool, warningContext string) (bool, error) {
	unlock := m.acquireLayerLock(candidate.Digest)
	defer unlock()

	layer, err := m.store.getLayer(candidate.Digest)
	if err != nil {
		return false, fmt.Errorf("failed to re-read layer metadata %s %s: %w", candidate.Digest, warningContext, err)
	}
	if layer == nil || layer.RefCount != 0 || layer.Path != candidate.Path {
		return false, nil
	}
	if requireExpiry {
		if layer.RefZeroAtUnix == 0 || now.Sub(time.Unix(layer.RefZeroAtUnix, 0)) < ttl {
			return false, nil
		}
	}

	if err := m.removeCachedTree(layer.Path); err != nil {
		logrus.WithError(err).Warnf("failed to remove cached layer %s %s", layer.Path, warningContext)
		return false, nil
	}
	if err := m.store.deleteLayer(candidate.Digest); err != nil {
		logrus.Warnf("failed to delete layer metadata %s %s: %v", candidate.Digest, warningContext, err)
		return false, nil
	}
	return true, nil
}

func (m *Manager) tryDeleteChainCandidate(candidate *ChainRecord, now time.Time, ttl time.Duration, requireExpiry bool, warningContext string) (bool, error) {
	unlock := m.acquireChainLock(candidate.ChainID)
	defer unlock()

	chain, err := m.store.getChain(candidate.ChainID)
	if err != nil {
		return false, fmt.Errorf("failed to re-read chain metadata %s %s: %w", candidate.ChainID, warningContext, err)
	}
	if chain == nil || chain.RefCount != 0 || chain.Path != candidate.Path {
		return false, nil
	}
	if requireExpiry {
		if chain.RefZeroAtUnix == 0 || now.Sub(time.Unix(chain.RefZeroAtUnix, 0)) < ttl {
			return false, nil
		}
	}

	if err := m.removeCachedTree(chain.Path); err != nil {
		logrus.WithError(err).Warnf("failed to remove cached lowerdir %s %s", chain.Path, warningContext)
		return false, nil
	}
	if err := m.store.deleteChain(candidate.ChainID); err != nil {
		logrus.Warnf("failed to delete chain metadata %s %s: %v", candidate.ChainID, warningContext, err)
		return false, nil
	}
	return true, nil
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func dirSizeBytes(root string) (int64, error) {
	var size int64
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		size += info.Size()
		return nil
	})
	if err != nil {
		return 0, err
	}
	return size, nil
}

func isNotMountedError(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == syscall.EINVAL || errno == syscall.ENOENT
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		if errors.As(pathErr.Err, &errno) {
			return errno == syscall.EINVAL || errno == syscall.ENOENT
		}
	}
	if strings.Contains(strings.ToLower(err.Error()), "not mounted") {
		return true
	}
	return false
}
