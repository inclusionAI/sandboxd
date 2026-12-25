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

package distillfs

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/sirupsen/logrus"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/diskusage"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageconfig"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imgcgroup"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/registryauth"
)

type DaemonCreateOpt struct {
	ID         string
	Name       string
	MountPoint string
	// OSS Object = ObjectPrefix + Name
	ObjectPrefix    string
	Endpoint        string
	Bucket          string
	AccessKeyID     string
	AccessKeySecret string
	// Source type: "oss" or "nydus"
	SourceType   string
	RegistryAuth string // For Nydus: Docker config path or credentials
	ImageURL     string // For Nydus: image URL to fetch bootstrap from registry
}

func (opts *DaemonCreateOpt) overwriteOSSConfig() bool {
	return opts.Endpoint != "" && opts.Bucket != "" && opts.ObjectPrefix != ""
}

type Manager interface {
	AcquireNydusRoot(context.Context, string) (func(), error)
	SetNydusMountLossHandler(func(context.Context, string) error)
	CreateDaemon(opts *DaemonCreateOpt) error
	GetDaemon(id string) *Daemon
	HasRunningDaemon(id string) bool
	CleanupDaemon(daemonID string) error
	ListDaemons() []DaemonInfo
	SetDaemonReferenced(daemonID string, referenced bool)
	ReconcileRecoveredDaemons() error
	StopMaintenance()
}

type manager struct {
	chunkDBSize       string
	mu                sync.RWMutex
	ctx               context.Context
	maintenanceCtx    context.Context
	cancelMaintenance context.CancelFunc
	workers           sync.WaitGroup

	binPath          string
	root             string
	ossCfgTemplate   BackendConfig // OSS backend config template
	nydusCfgTemplate BackendConfig // Nydus backend config template
	daemons          map[string]*Daemon
	nydusClient      NydusClient           // Client for fetching Nydus images
	ossAuths         OSSAuthsConfig        // OSS authentication credentials
	registryAuths    RegistryAuthsConfig   // Registry authentication credentials
	cgroupCtrl       *imgcgroup.Controller // Memory cgroup for daemon processes (nil = disabled)

	// recovered tracks daemons loaded from disk and whether restored sandbox
	// filesystem state still references them. A nil map means reconciliation
	// has completed.
	recovered             map[string]bool
	nydusMountLossHandler atomic.Pointer[func(context.Context, string) error]
}

// NydusClient interface for fetching Nydus images and extracting bootstrap.
// FetchAndExtractBootstrap returns the bootstrap path and image config.
type NydusClient interface {
	FetchAndExtractBootstrapWithImageConfig(ctx context.Context, imageURL string, outputDir string, proxyURL string) (string, []string, *imageconfig.Process, error)
}

// ChunkDBStats represents the output of 'distill_fs stats-chunk' command
type ChunkDBStats struct {
	AccessTime struct {
		NewestEpochSecs int64 `json:"newest_epoch_secs"`
		OldestEpochSecs int64 `json:"oldest_epoch_secs"`
	} `json:"access_time"`
	Chunks struct {
		RepairProgress  string `json:"repair_progress"`
		TotalCount      int64  `json:"total_count"`
		IndexIncomplete bool   `json:"index_incomplete"`
		TrimPending     bool   `json:"trim_pending"`
	} `json:"chunks"`
	Readers struct {
		Current      int64 `json:"current"`
		Max          int64 `json:"max"`
		StaleCleared int64 `json:"stale_cleared"`
	} `json:"readers"`
	Storage struct {
		AllocatedSizeBytes int64  `json:"allocated_size_bytes"`
		FreeSizeBytes      int64  `json:"free_size_bytes"`
		TotalSizeBytes     int64  `json:"total_size_bytes"`
		UsagePercent       string `json:"usage_percent"`
		UsedSizeBytes      int64  `json:"used_size_bytes"`
	} `json:"storage"`
}

// ManagerConfig holds configuration for creating a new Manager
type ManagerConfig struct {
	ChunkDBSize       string          // Whole bytes or integer B/KiB/MiB/GiB/TiB; empty preserves defaults.
	Context           context.Context // Context for tracing and cancellation (optional, defaults to Background)
	Root              string          // Root working directory
	OSSCfgPath        string          // Path to OSS config template file
	NydusCfgPath      string          // Path to Nydus config template file
	BinPath           string          // Path to distill_fs binary
	NydusClient       NydusClient     // Client for fetching Nydus images
	OSSAuthsPath      string          // Path to OSS auths file (oss_auths.json)
	RegistryAuthsPath string          // Path to registry auths file (registry_auths.json)
	CgroupMemoryLimit int64           // Memory limit in bytes for distill_fs cgroup (0 = no limit)
	DisableCgroup     bool            // Never create or modify a distill_fs cgroup
}

func NewManager(config *ManagerConfig) (Manager, error) {
	if config == nil {
		return nil, fmt.Errorf("config cannot be nil")
	}

	size, err := normalizeChunkDBSize(config.ChunkDBSize)
	if err != nil {
		return nil, err
	}

	// Default to background context if not provided
	ctx := config.Context
	if ctx == nil {
		ctx = context.Background()
	}

	var cgroupCtrl *imgcgroup.Controller
	if !config.DisableCgroup {
		cgroupCtrl = imgcgroup.NewController(config.CgroupMemoryLimit)
	}
	mgr := &manager{
		chunkDBSize:      size,
		ctx:              ctx,
		binPath:          config.BinPath,
		root:             config.Root,
		ossCfgTemplate:   BackendConfig{},
		nydusCfgTemplate: BackendConfig{},
		daemons:          map[string]*Daemon{},
		recovered:        map[string]bool{},
		nydusClient:      config.NydusClient,
		cgroupCtrl:       cgroupCtrl,
	}
	if err := mgr.prepare(config.OSSCfgPath, config.NydusCfgPath, config.OSSAuthsPath, config.RegistryAuthsPath); err != nil {
		return nil, fmt.Errorf("failed to prepare distillfs manager: %w", err)
	}
	if err := mgr.loadExistedDaemons(); err != nil {
		return nil, fmt.Errorf("failed to load existed daemons: %w", err)
	}
	mgr.addExistingDaemonsToCgroup()
	mgr.startMaintenance(chunkDBInterval)
	return mgr, nil
}

// Daemons can survive a module restart. Cancel only the background workers.
func (mgr *manager) startMaintenance(interval time.Duration) {
	mgr.maintenanceCtx, mgr.cancelMaintenance = context.WithCancel(mgr.ctx)
	mgr.workers.Go(mgr.gcWorker)
	mgr.workers.Go(func() { mgr.chunkDBCleanupWorker(interval) })
}

func (mgr *manager) StopMaintenance() {
	mgr.cancelMaintenance()
	mgr.workers.Wait()
}

func (mgr *manager) daemonList() []*Daemon {
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()

	var daemons []*Daemon
	for _, d := range mgr.daemons {
		daemons = append(daemons, d)
	}

	return daemons
}

func (mgr *manager) checkDaemons() {
	daemons := mgr.daemonList()

	for _, daemon := range daemons {
		if daemon.IsAlive() {
			continue
		}
		logrus.WithFields(daemon.daemonLogFields()).Warn("daemon dead, do remount")
		err := daemon.Mount()
		if err != nil {
			logrus.WithFields(daemon.daemonLogFields()).WithError(err).Error("failed to remount daemon")
		}
	}
}

func (mgr *manager) loadExistedDaemons() error {
	daemonConfigDir := filepath.Join(mgr.root, "daemon_configs")
	entries, err := os.ReadDir(daemonConfigDir)
	if err != nil {
		return fmt.Errorf("failed to read daemon configs: %w", err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		d := &Daemon{ctx: mgr.ctx, binPath: mgr.binPath, cgroupCtrl: mgr.cgroupCtrl, chunkDBSize: mgr.chunkDBSize, beforeRemount: mgr.notifyNydusMountLoss}
		metaFilePath := filepath.Join(daemonConfigDir, entry.Name())
		if err = d.LoadExisted(metaFilePath); err != nil {
			logrus.Errorf("failed to load daemon from meta file %s: %v", metaFilePath, err)
			continue
		}
		d.savedPath = filepath.Join(daemonConfigDir, d.meta.ID+".json")
		mgr.daemons[d.meta.ID] = d
		mgr.recovered[d.meta.ID] = false
	}
	return nil
}

// addExistingDaemonsToCgroup adds alive daemon PIDs to the cgroup on restart.
func (mgr *manager) addExistingDaemonsToCgroup() {
	if !mgr.cgroupCtrl.Enabled() {
		return
	}
	for _, d := range mgr.daemons {
		pid, err := d.liveDaemonPID()
		if err != nil || pid == 0 {
			continue
		}
		if err := mgr.cgroupCtrl.AddPID(pid); err != nil {
			logrus.Warnf("cgroup: failed to add existing daemon %s (pid %d): %v", d.meta.ID, pid, err)
		} else {
			logrus.Infof("cgroup: added existing daemon %s (pid %d) to cgroup", d.meta.ID, pid)
		}
	}
}

func (mgr *manager) prepare(ossCfgPath string, nydusCfgPath string, ossAuthsPath string, registryAuthsPath string) error {
	// chunk db
	err := os.MkdirAll(filepath.Join(mgr.root, "chunk_db"), 0755)
	if err != nil {
		return fmt.Errorf("failed to create chunk_db dir: %w", err)
	}
	// meta db root dir
	err = os.MkdirAll(filepath.Join(mgr.root, "image_metas"), 0755)
	if err != nil {
		return fmt.Errorf("failed to create image_meta dir: %w", err)
	}
	// daemons root dir
	err = os.MkdirAll(filepath.Join(mgr.root, "daemons"), 0755)
	if err != nil {
		return fmt.Errorf("failed to create daemons dir: %w", err)
	}
	// daemon config root dir
	err = os.MkdirAll(filepath.Join(mgr.root, "daemon_configs"), 0755)
	if err != nil {
		return fmt.Errorf("failed to create daemon configs dir: %w", err)
	}
	// daemon log staging dir (for extracting WARN/ERROR before cleanup)
	err = os.MkdirAll(filepath.Join(mgr.root, daemonLogStagingDir), 0755)
	if err != nil {
		return fmt.Errorf("failed to create daemon_log_staging dir: %w", err)
	}
	// Clean up any stale staged daemon logs from previous runs
	if entries, readErr := os.ReadDir(filepath.Join(mgr.root, daemonLogStagingDir)); readErr == nil {
		for _, e := range entries {
			if e.Type().IsRegular() {
				os.Remove(filepath.Join(mgr.root, daemonLogStagingDir, e.Name()))
			}
		}
	}

	// Load OSS config template if provided
	if ossCfgPath != "" {
		file, err := os.Open(ossCfgPath)
		if err != nil {
			return fmt.Errorf("failed to open oss config template file: %w", err)
		}
		defer file.Close()
		if err = json.NewDecoder(file).Decode(&mgr.ossCfgTemplate); err != nil {
			return fmt.Errorf("failed to load oss config template file: %w", err)
		}
	} else {
		return fmt.Errorf("oss config template path is required")
	}

	// Load Nydus config template if provided
	if nydusCfgPath != "" {
		file, err := os.Open(nydusCfgPath)
		if err != nil {
			return fmt.Errorf("failed to open nydus config template file: %w", err)
		}
		defer file.Close()
		if err = json.NewDecoder(file).Decode(&mgr.nydusCfgTemplate); err != nil {
			return fmt.Errorf("failed to load nydus config template file: %w", err)
		}
	} else {
		return fmt.Errorf("nydus config template path is required")
	}

	// Load OSS auths
	if ossAuthsPath != "" {
		file, err := os.Open(ossAuthsPath)
		if err != nil {
			return fmt.Errorf("failed to open OSS auths file: %w", err)
		}
		defer file.Close()
		mgr.ossAuths = make(OSSAuthsConfig)
		if err = json.NewDecoder(file).Decode(&mgr.ossAuths); err != nil {
			return fmt.Errorf("failed to load OSS auths file: %w", err)
		}
		logrus.Infof("loaded OSS auths for %d endpoint/bucket pairs", len(mgr.ossAuths))
	} else {
		return fmt.Errorf("oss auths path is required")
	}

	// Load registry auths
	if registryAuthsPath != "" {
		auths, err := registryauth.Load(registryAuthsPath)
		if err != nil {
			return fmt.Errorf("failed to load registry auths file: %w", err)
		}
		mgr.registryAuths = auths
		logrus.Infof("loaded registry auths for %d hosts/repos", len(mgr.registryAuths))
	} else {
		return fmt.Errorf("registry auths path is required")
	}

	return nil
}

func (mgr *manager) newDaemon(opts *DaemonCreateOpt) (*Daemon, error) {
	// Default to OSS if source type not specified
	sourceType := opts.SourceType
	if sourceType == "" {
		sourceType = "oss"
	}

	switch sourceType {
	case "nydus":
		return mgr.setupNydusDaemon(opts)
	case "oss":
		fallthrough
	default:
		return mgr.setupOSSDaemon(opts)
	}
}

// setupOSSDaemon creates a daemon for OSS source type
func (mgr *manager) setupOSSDaemon(opts *DaemonCreateOpt) (*Daemon, error) {
	d := &Daemon{
		chunkDBSize: mgr.chunkDBSize,
		ctx:         mgr.ctx,
		config:      &BackendConfig{},
		cgroupCtrl:  mgr.cgroupCtrl,
	}
	d.meta.Name = opts.Name
	d.meta.ID = opts.ID
	d.meta.SourceType = "oss"

	if opts.MountPoint == "" {
		opts.MountPoint = filepath.Join(mgr.root, "mnt", d.meta.ID)
	}
	if err := os.MkdirAll(opts.MountPoint, 0755); err != nil {
		return nil, fmt.Errorf("failed to create mountpoint dir: %w", err)
	}
	d.meta.MountPoint = opts.MountPoint
	*d.config = mgr.ossCfgTemplate.DeepCopy()

	// Override OSS config if provided
	if opts.overwriteOSSConfig() {
		if d.config.Oss == nil {
			d.config.Oss = &OssConfig{}
		}
		d.config.Oss.Endpoint = opts.Endpoint
		d.config.Oss.BucketName = opts.Bucket
		d.config.Oss.ObjectPrefix = opts.ObjectPrefix
		logrus.Infof("overwriting OSS config (%s, %s, %s)",
			d.config.Oss.Endpoint, d.config.Oss.BucketName, d.config.Oss.ObjectPrefix)
	}
	if opts.AccessKeyID != "" && d.config.Oss != nil {
		d.config.Oss.AccessKeyId = opts.AccessKeyID
	}
	if opts.AccessKeySecret != "" && d.config.Oss != nil {
		d.config.Oss.AccessKeySecret = opts.AccessKeySecret
	}

	// If auth not provided, try to look up from ossAuths by endpoint/bucket
	if d.config.Oss != nil && d.config.Oss.AccessKeyId == "" && mgr.ossAuths != nil {
		endpoint := d.config.Oss.Endpoint
		bucket := d.config.Oss.BucketName
		lookupKey := endpoint + "/" + bucket
		if authEntry, ok := mgr.ossAuths[lookupKey]; ok {
			d.config.Oss.AccessKeyId = authEntry.AccessKeyID
			d.config.Oss.AccessKeySecret = authEntry.AccessKeySecret
			logrus.Infof("populated OSS auth for %s from auth file", lookupKey)
		} else {
			logrus.Debugf("no OSS auth found for %s in auth file", lookupKey)
		}
	}

	d.binPath = mgr.binPath
	err := os.MkdirAll(filepath.Join(mgr.root, "image_metas", d.meta.ID), 0755)
	if err != nil {
		return nil, fmt.Errorf("failed to create image meta dir: %w", err)
	}
	daemonDir := filepath.Join(mgr.root, "daemons", d.meta.ID)
	if err = os.MkdirAll(daemonDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create daemon dir: %w", err)
	}
	d.meta.DaemonDir = daemonDir
	d.meta.ImageMetaDir = filepath.Join(mgr.root, "image_metas", d.meta.ID)
	d.meta.DaemonLogPath = filepath.Join(daemonDir, "daemon.log")
	d.meta.PidFilePath = filepath.Join(daemonDir, "pid")
	d.meta.ChunkDBDir = filepath.Join(mgr.root, "chunk_db")
	d.meta.CachePath = filepath.Join(daemonDir, "cache")
	d.meta.CfgPath = filepath.Join(daemonDir, "backend.cfg")
	d.savedPath = filepath.Join(mgr.root, "daemon_configs", d.meta.ID+".json")
	d.updateExpired()

	return d, nil
}

// setupNydusDaemon creates a daemon for Nydus source type
func (mgr *manager) setupNydusDaemon(opts *DaemonCreateOpt) (*Daemon, error) {
	d := &Daemon{
		chunkDBSize:   mgr.chunkDBSize,
		ctx:           mgr.ctx,
		config:        &BackendConfig{},
		nydusClient:   mgr.nydusClient,
		cgroupCtrl:    mgr.cgroupCtrl,
		beforeRemount: mgr.notifyNydusMountLoss,
	}
	d.meta.Name = opts.Name
	d.meta.ID = opts.ID
	d.meta.SourceType = "nydus"
	d.meta.ImageURL = opts.ImageURL

	if opts.MountPoint == "" {
		opts.MountPoint = filepath.Join(mgr.root, "mnt", d.meta.ID)
	}
	if err := os.MkdirAll(opts.MountPoint, 0755); err != nil {
		return nil, fmt.Errorf("failed to create mountpoint dir: %w", err)
	}
	d.meta.MountPoint = opts.MountPoint

	// Use Nydus config template (which should be a Nydus backend config with backend_type set)
	*d.config = mgr.nydusCfgTemplate.DeepCopy()
	d.binPath = mgr.binPath

	// Extract proxy URL from nydus config template
	if d.config.Registry != nil && d.config.Registry.Proxy != nil && d.config.Registry.Proxy.Url != "" {
		d.proxyURL = d.config.Registry.Proxy.Url
		logrus.Infof("using proxy %s for bootstrap download", d.proxyURL)
	}

	// Populate registry host/repo from image URL and fill auth if needed.
	if opts.ImageURL != "" && d.config.Registry != nil {
		ref, err := name.ParseReference(opts.ImageURL)
		if err != nil {
			logrus.Warnf("failed to parse image URL %s for registry config: %v", opts.ImageURL, err)
		} else {
			host := ref.Context().RegistryStr()
			repo := ref.Context().RepositoryStr()
			d.config.Registry.Host = host
			d.config.Registry.Repo = repo
			if policy, ok := mgr.nydusClient.(interface{ RegistryScheme(string) (string, bool) }); ok {
				if scheme, configured := policy.RegistryScheme(opts.ImageURL); configured {
					d.config.Registry.Scheme = scheme
				}
			}
			logrus.Infof("populated registry host/repo from image URL: %s/%s", host, repo)

			// Try to populate registry auth from registry auths file if not already set.
			if mgr.registryAuths != nil && d.config.Registry.Auth == "" {
				// Try host/repo first, then fallback to host only.
				hostRepo := host + "/" + repo
				if authEntry, ok := mgr.registryAuths[hostRepo]; ok {
					d.config.Registry.Auth = authEntry.Auth
					logrus.Infof("populated registry auth for %s from auth file", hostRepo)
				} else if authEntry, ok := mgr.registryAuths[host]; ok {
					d.config.Registry.Auth = authEntry.Auth
					logrus.Infof("populated registry auth for host %s from auth file", host)
				} else {
					logrus.Debugf("no registry auth found for %s or %s in auth file", hostRepo, host)
				}
			}
		}
	}

	// Create necessary directories
	err := os.MkdirAll(filepath.Join(mgr.root, "image_metas", d.meta.ID), 0755)
	if err != nil {
		return nil, fmt.Errorf("failed to create image meta dir: %w", err)
	}

	daemonDir := filepath.Join(mgr.root, "daemons", d.meta.ID)
	if err = os.MkdirAll(daemonDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create daemon dir: %w", err)
	}

	// Setup cache directory for Nydus
	cacheDir := filepath.Join(daemonDir, "cache_dir")
	if err = os.MkdirAll(cacheDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create cache dir: %w", err)
	}

	d.meta.DaemonDir = daemonDir
	d.meta.ImageMetaDir = filepath.Join(mgr.root, "image_metas", d.meta.ID)
	d.meta.DaemonLogPath = filepath.Join(daemonDir, "daemon.log")
	d.meta.PidFilePath = filepath.Join(daemonDir, "pid")
	d.meta.ChunkDBDir = filepath.Join(mgr.root, "chunk_db")
	d.meta.CacheDir = cacheDir
	d.meta.CfgPath = filepath.Join(daemonDir, "backend.cfg")
	// BootstrapPath will be set during Mount() when bootstrap is downloaded
	d.savedPath = filepath.Join(mgr.root, "daemon_configs", d.meta.ID+".json")
	d.updateExpired()

	return d, nil
}

func (mgr *manager) CreateDaemon(opts *DaemonCreateOpt) error {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	if d, ok := mgr.daemons[opts.ID]; ok {
		d.updateExpired()
		// Clear mountFailed: a new CreateDaemon call means the caller intends
		// to use this daemon, so GC should not clean it up.
		d.mountFailed.Store(false)
		return nil
	}
	d, err := mgr.newDaemon(opts)
	if err != nil {
		return err
	}
	mgr.daemons[d.meta.ID] = d
	return nil
}

// HasRunningDaemon checks a candidate without extending its lifetime or
// clearing a failed mount's GC flag as GetDaemon would.
func (mgr *manager) HasRunningDaemon(id string) bool {
	mgr.mu.RLock()
	d := mgr.daemons[id]
	mgr.mu.RUnlock()
	return d != nil && d.getState() == DaemonStateRunning && d.IsAlive()
}

// AcquireNydusRoot prevents replacement until the caller registers its
// sandbox. Non-Nydus roots don't need a lease.
func (mgr *manager) AcquireNydusRoot(ctx context.Context, path string) (func(), error) {
	d := mgr.findNydusRoot(path)
	if d == nil {
		return func() {}, nil
	}
	unlock, err := d.acquireReadyRoot(ctx)
	if err != nil || unlock != nil {
		return unlock, err
	}
	// A cached root can reach here without calling the image mounter.
	if err := d.MountContext(ctx); err != nil {
		return nil, err
	}
	unlock, err = d.acquireReadyRoot(ctx)
	if err == nil && unlock == nil {
		err = fmt.Errorf("Nydus root %s disconnected during acquisition", path)
	}
	return unlock, err
}

func (mgr *manager) findNydusRoot(path string) *Daemon {
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()
	// Default image-manager mounts use the daemon ID as the basename.
	if d := mgr.daemons[filepath.Base(path)]; d != nil && d.meta.SourceType == "nydus" && d.MountPoint() == path {
		return d
	}
	for _, d := range mgr.daemons {
		if d.meta.SourceType == "nydus" && d.MountPoint() == path {
			return d
		}
	}
	return nil
}

func (mgr *manager) SetNydusMountLossHandler(handler func(context.Context, string) error) {
	mgr.nydusMountLossHandler.Store(&handler)
}

func (mgr *manager) notifyNydusMountLoss(ctx context.Context, path string) error {
	if handler := mgr.nydusMountLossHandler.Load(); handler != nil && *handler != nil {
		return (*handler)(ctx, path)
	}
	return nil
}

func (mgr *manager) GetDaemon(id string) *Daemon {
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()

	d, ok := mgr.daemons[id]
	if ok {
		d.updateExpired()
		// Clear mountFailed: the caller retrieved this daemon to use it
		// (typically followed by d.Mount()). This prevents GC from cleaning
		// up the daemon in the window between GetDaemon and Mount.
		d.mountFailed.Store(false)
		return d
	}
	return nil
}

// cleanupDaemonResources removes all daemon resources from disk
// Caller must hold mgr.mu lock
func (mgr *manager) cleanupDaemonResources(d *Daemon) {
	logrus.WithFields(d.daemonLogFields()).Info("cleaning daemon resources")

	// Clean mount point to ensure FUSE filesystem is unmounted
	if err := d.cleanMountPoint(); err != nil {
		logrus.WithFields(d.daemonLogFields()).WithError(err).Warn("failed to clean mount point")
	}

	// Remove mount point directory if it's using the default path
	if d.meta.MountPoint != "" {
		defaultMountPath := filepath.Join(mgr.root, "mnt", d.meta.ID)
		if d.meta.MountPoint == defaultMountPath {
			if err := os.Remove(d.meta.MountPoint); err != nil && !os.IsNotExist(err) {
				logrus.Warnf("failed to remove mount point directory %s: %v", d.meta.MountPoint, err)
			}
		}
	}

	// Rescue daemon log for WARN/ERROR extraction before removing daemon dir
	rescueDaemonLog(mgr.root, d)

	// Clean daemon working directory
	if d.meta.DaemonDir != "" {
		if err := os.RemoveAll(d.meta.DaemonDir); err != nil {
			logrus.WithFields(d.daemonLogFields()).WithError(err).Warn("failed to remove daemon dir")
		}
	}

	// Clean image metadata directory
	if d.meta.ImageMetaDir != "" {
		if err := os.RemoveAll(d.meta.ImageMetaDir); err != nil {
			logrus.WithFields(d.daemonLogFields()).WithError(err).Warn("failed to remove image meta dir")
		}
	}

	// Clean daemon config file
	if d.savedPath != "" {
		if err := os.Remove(d.savedPath); err != nil && !os.IsNotExist(err) {
			logrus.WithFields(d.daemonLogFields()).WithError(err).Warn("failed to remove daemon config")
		}
	}
}

// getDiskUsage returns the disk usage percentage for the given path
func (mgr *manager) getDiskUsage(path string) (float64, error) {
	return diskusage.UsedPercentByFree(path)
}

func (mgr *manager) gcDaemons() {
	for _, d := range mgr.daemonList() {
		if d.meta.SourceType == "nydus" && d.shutdownPending.Load() && !d.referenced.Load() {
			if err := d.retryNydusShutdown(mgr.maintenanceCtx); err != nil {
				logrus.WithFields(d.daemonLogFields()).WithError(err).Warn("retry unreferenced Nydus shutdown")
			}
		}
	}
	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	// First pass: collect daemons stuck after mount timeout.
	var failedDaemons []*Daemon
	for _, d := range mgr.daemons {
		if d.mountFailed.Load() && !d.keepNydusMount() {
			failedDaemons = append(failedDaemons, d)
		}
	}

	// Unmount alive failed daemons outside mgr.mu to avoid contention.
	// unmountForGC checks mountFailed under d.mu — if a new mount() cleared
	// the flag since we released mgr.mu, the unmount is safely aborted.
	if len(failedDaemons) > 0 {
		mgr.mu.Unlock()
		for _, d := range failedDaemons {
			if d.IsAlive() {
				logrus.WithFields(d.daemonLogFields()).Warn("gc: unmounting daemon with failed mount but running process")
				d.unmountForGC()
			}
		}
		mgr.mu.Lock()

		// Re-check and clean up: only delete daemons still marked as failed.
		for _, d := range failedDaemons {
			if mgr.daemons[d.meta.ID] != d || !d.mountFailed.Load() || d.keepNydusMount() {
				continue
			}
			logrus.WithFields(d.daemonLogFields()).Info("gc: cleaning daemon with failed mount")
			mgr.cleanupDaemonResources(d)
			delete(mgr.daemons, d.meta.ID)
		}
	}

	// Second pass: normal expiry-based GC.
	nrToDelete := 4
	for _, d := range mgr.daemons {
		if d.keepNydusMount() || d.IsAlive() || time.Now().UnixNano() < d.expiredAt {
			continue
		}
		logrus.WithFields(d.daemonLogFields()).Info("delete daemon")

		mgr.cleanupDaemonResources(d)
		delete(mgr.daemons, d.meta.ID)

		nrToDelete--
		if nrToDelete <= 0 {
			break
		}
	}
}

// gcDaemonsByDiskPressure cleans up inactive daemons when disk usage exceeds threshold
func (mgr *manager) gcDaemonsByDiskPressure() {
	// Check disk usage
	usagePercent, err := mgr.getDiskUsage(mgr.root)
	if err != nil {
		logrus.Errorf("failed to get disk usage: %v", err)
		return
	}

	logrus.Debugf("disk usage: %.2f%%", usagePercent)

	// Only trigger GC when disk usage > 90%
	if usagePercent <= 90.0 {
		return
	}

	logrus.Warnf("disk usage %.2f%% exceeds threshold, triggering daemon GC", usagePercent)

	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	// Collect inactive daemons (not alive and expired)
	type daemonWithExpiry struct {
		daemon    *Daemon
		expiredAt int64
	}
	var inactiveDaemons []daemonWithExpiry

	for _, d := range mgr.daemons {
		// Only collect inactive daemons (not alive)
		if !d.IsAlive() {
			inactiveDaemons = append(inactiveDaemons, daemonWithExpiry{
				daemon:    d,
				expiredAt: d.expiredAt,
			})
		}
	}

	if len(inactiveDaemons) == 0 {
		logrus.Info("no inactive daemons available for cleanup")
		return
	}

	// Sort by expiredAt from smallest to largest (oldest first)
	sort.Slice(inactiveDaemons, func(i, j int) bool {
		return inactiveDaemons[i].expiredAt < inactiveDaemons[j].expiredAt
	})

	// Clean up daemons until disk usage drops below 85% or no more daemons to clean
	cleaned := 0
	for _, item := range inactiveDaemons {
		d := item.daemon
		if d.keepNydusMount() {
			continue
		}
		logrus.WithFields(d.daemonLogFields()).WithField("expired_at", d.expiredAt).Info("cleaning up inactive daemon due to disk pressure")

		mgr.cleanupDaemonResources(d)
		delete(mgr.daemons, d.meta.ID)
		cleaned++

		// Re-check disk usage after each cleanup
		usagePercent, err = mgr.getDiskUsage(mgr.root)
		if err != nil {
			logrus.Errorf("failed to re-check disk usage: %v", err)
			break
		}

		logrus.Infof("disk usage after cleanup: %.2f%%", usagePercent)

		// Stop if usage drops below 85%
		if usagePercent < 85.0 {
			logrus.Infof("disk usage dropped to %.2f%%, stopping cleanup", usagePercent)
			break
		}
	}

	logrus.Infof("disk pressure GC completed, cleaned %d inactive daemons", cleaned)
}

func (mgr *manager) gcWorker() {
	gcTicker := time.NewTicker(2 * time.Minute)
	defer gcTicker.Stop()

	for {
		select {
		case <-mgr.maintenanceCtx.Done():
			return
		case <-gcTicker.C:
		}
		mgr.mu.RLock()
		total := len(mgr.daemons)
		recovering := mgr.recovered != nil
		mgr.mu.RUnlock()
		logrus.Infof("try gc daemons, total daemons number: %d", total)
		if recovering {
			continue
		}

		// First check if disk pressure requires urgent cleanup
		mgr.gcDaemonsByDiskPressure()

		// Then run normal GC for expired daemons
		mgr.gcDaemons()
	}
}

// CleanupDaemon manually cleans up a daemon and all its resources.
// The daemon must be in Stopped state. Caller should Unmount() first if needed.
func (mgr *manager) CleanupDaemon(daemonID string) error {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()

	d, ok := mgr.daemons[daemonID]
	if !ok {
		return fmt.Errorf("daemon not found: %s", daemonID)
	}

	// Only allow cleanup when daemon is stopped
	state := d.getState()
	if state != DaemonStateStopped {
		return fmt.Errorf("daemon %s is not stopped (state=%d), unmount it first", daemonID, state)
	}
	if d.keepNydusMount() {
		return fmt.Errorf("Nydus daemon %s is still referenced", daemonID)
	}

	mgr.cleanupDaemonResources(d)
	delete(mgr.daemons, d.meta.ID)
	delete(mgr.recovered, daemonID)
	logrus.WithFields(d.daemonLogFields()).Info("successfully cleaned daemon")

	return nil
}

// SetDaemonReferenced pins Nydus mounts until the image owner releases them.
func (mgr *manager) SetDaemonReferenced(daemonID string, referenced bool) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if daemon := mgr.daemons[daemonID]; daemon != nil {
		daemon.referenced.Store(referenced)
	}
	if _, ok := mgr.recovered[daemonID]; ok {
		mgr.recovered[daemonID] = referenced
	}
}

// ReconcileRecoveredDaemons removes daemons that are not referenced by any
// recovered sandbox. Failed cleanups remain candidates for the next call.
func (mgr *manager) ReconcileRecoveredDaemons() error {
	mgr.mu.RLock()
	candidates := make(map[string]*Daemon)
	for id, referenced := range mgr.recovered {
		if !referenced {
			candidates[id] = mgr.daemons[id]
		}
	}
	mgr.mu.RUnlock()

	var retErr error
	for id, daemon := range candidates {
		if daemon == nil {
			continue
		}
		if err := daemon.Unmount(); err != nil {
			retErr = fmt.Errorf("unmount recovered daemon %s: %w", id, err)
			continue
		}
		if daemon.IsAlive() {
			retErr = fmt.Errorf("recovered daemon %s is still running", id)
			continue
		}
		mounted, err := isMountPoint(daemon.MountPoint())
		if err != nil {
			retErr = fmt.Errorf("check recovered daemon %s mount: %w", id, err)
			continue
		}
		if mounted {
			retErr = fmt.Errorf("recovered daemon %s is still mounted", id)
			continue
		}
		if err := mgr.CleanupDaemon(id); err != nil {
			retErr = fmt.Errorf("cleanup recovered daemon %s: %w", id, err)
		}
	}

	mgr.mu.Lock()
	pending := 0
	for _, referenced := range mgr.recovered {
		if !referenced {
			pending++
		}
	}
	if pending == 0 {
		mgr.recovered = nil
	}
	mgr.mu.Unlock()

	if retErr != nil {
		return retErr
	}
	if pending > 0 {
		return fmt.Errorf("%d recovered distillfs daemons still need cleanup", pending)
	}
	return nil
}

// ListDaemons returns basic information about all daemons
func (mgr *manager) ListDaemons() []DaemonInfo {
	mgr.mu.RLock()
	defer mgr.mu.RUnlock()

	infos := make([]DaemonInfo, 0, len(mgr.daemons))
	for _, d := range mgr.daemons {
		infos = append(infos, DaemonInfo{
			ID:         d.meta.ID,
			Name:       d.meta.Name,
			MountPoint: d.meta.MountPoint,
			SourceType: d.meta.SourceType,
			IsAlive:    d.IsAlive(),
		})
	}

	return infos
}

// Maintenance commands are serialized by the worker. Bound both the wait and
// captured output so a wedged writer or repeated LMDB errors cannot exhaust it.
const (
	chunkDBInterval     = 30 * time.Second
	chunkDBStatsTimeout = 10 * time.Second
	chunkDBGCTimeout    = 3 * time.Minute
	chunkDBOutputLimit  = 16 << 10
)

type commandOutput struct {
	tail      []byte
	truncated bool
}

func (b *commandOutput) Write(p []byte) (int, error) {
	n := len(p)
	if excess := len(b.tail) + n - chunkDBOutputLimit; excess > 0 {
		b.truncated = true
		if n >= chunkDBOutputLimit {
			b.tail = b.tail[:0]
			p = p[n-chunkDBOutputLimit:]
		} else {
			b.tail = b.tail[:copy(b.tail, b.tail[excess:])]
		}
	}
	b.tail = append(b.tail, p...)
	return n, nil
}

func (mgr *manager) runChunkDB(command string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(mgr.maintenanceCtx, timeout)
	defer cancel()
	args := chunkDBArgs(command, filepath.Join(mgr.root, "chunk_db"), mgr.chunkDBSize)
	cmd := exec.CommandContext(ctx, mgr.binPath, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		// A wrapper may leave children holding the database or output pipes.
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	var stdout, stderr commandOutput
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("%s: %w, stderr: %s, stdout: %s", command, err, stripANSI(string(stderr.tail)), stripANSI(string(stdout.tail)))
	}
	if command == "stats-chunk" && stdout.truncated {
		return nil, fmt.Errorf("stats-chunk output exceeds %d bytes, tail=%q", chunkDBOutputLimit, outputSnippet(stdout.tail))
	}
	return stdout.tail, nil
}

func outputSnippet(out []byte) string {
	return stripANSI(string(out[max(0, len(out)-512):]))
}

func (mgr *manager) checkChunkDBStats() (*ChunkDBStats, error) {
	out, err := mgr.runChunkDB("stats-chunk", chunkDBStatsTimeout)
	if err != nil {
		return nil, err
	}
	var stats ChunkDBStats
	if err := json.Unmarshal(out, &stats); err != nil {
		return nil, fmt.Errorf("parse stats-chunk output: %w, tail=%q", err, outputSnippet(out))
	}
	s := stats.Storage
	if s.TotalSizeBytes <= 0 || s.UsedSizeBytes < 0 || s.UsedSizeBytes > s.TotalSizeBytes {
		return nil, fmt.Errorf("invalid ChunkDB usage %d/%d", s.UsedSizeBytes, s.TotalSizeBytes)
	}
	return &stats, nil
}

// stripANSI removes ANSI escape codes from the given string
func stripANSI(s string) string {
	// Regex pattern matches all ANSI escape sequences
	ansiPattern := regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	return ansiPattern.ReplaceAllString(s, "")
}

// formatBytes converts bytes to human-readable format (KB, MB, GB, TB)
func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"KB", "MB", "GB", "TB"}
	return fmt.Sprintf("%.2f %s", float64(bytes)/float64(div), units[exp])
}

// formatChunkDBStats formats ChunkDB stats into a human-readable string
func formatChunkDBStats(stats *ChunkDBStats) string {
	newestTime := time.Unix(stats.AccessTime.NewestEpochSecs, 0).Format("2006-01-02 15:04:05")
	oldestTime := time.Unix(stats.AccessTime.OldestEpochSecs, 0).Format("2006-01-02 15:04:05")

	return fmt.Sprintf("chunks=%d, index_incomplete=%t, trim_pending=%t, readers=%d/%d(stale_cleared=%d), usage=%s%%, used=%s, allocated=%s, free=%s, total=%s, access_time=[%s ~ %s]",
		stats.Chunks.TotalCount,
		stats.Chunks.IndexIncomplete,
		stats.Chunks.TrimPending,
		stats.Readers.Current,
		stats.Readers.Max,
		stats.Readers.StaleCleared,
		stats.Storage.UsagePercent,
		formatBytes(stats.Storage.UsedSizeBytes),
		formatBytes(stats.Storage.AllocatedSizeBytes),
		formatBytes(stats.Storage.FreeSizeBytes),
		formatBytes(stats.Storage.TotalSizeBytes),
		oldestTime,
		newestTime)
}

func (mgr *manager) gcChunkDB() error {
	_, err := mgr.runChunkDB("gc-chunk", chunkDBGCTimeout)
	return err
}

// One schedule per worker. Only consecutive stalled passes back off.
type chunkDBSchedule struct {
	stalled int
	delay   time.Duration
}

func (s *chunkDBSchedule) retry(interval time.Duration, err error) time.Duration {
	if err == nil {
		s.delay = 0
		return interval
	}
	s.delay = min(5*time.Minute, max(interval, 2*s.delay))
	return s.delay
}

func (mgr *manager) maintainChunkDB(schedule *chunkDBSchedule) error {
	stalled := schedule.stalled
	schedule.stalled = 0
	before, err := mgr.checkChunkDBStats()
	if err != nil {
		return err
	}
	// Match distill-fs's 80% threshold without parsing rounded percentages.
	s := before.Storage
	if !before.Chunks.TrimPending && !before.Chunks.IndexIncomplete && s.UsedSizeBytes < s.TotalSizeBytes-s.TotalSizeBytes/5 {
		logrus.Debugf("ChunkDB stats: %s", formatChunkDBStats(before))
		return nil
	}
	start := time.Now()
	if err := mgr.gcChunkDB(); err != nil {
		return err
	}
	after, err := mgr.checkChunkDBStats()
	if err != nil {
		return err
	}
	if after.Chunks.IndexIncomplete || after.Chunks.TrimPending {
		// Healthy repair can advance the cursor without freeing any pages.
		if after.Storage.UsedSizeBytes >= s.UsedSizeBytes && after.Chunks.TotalCount >= before.Chunks.TotalCount &&
			after.Chunks.RepairProgress == before.Chunks.RepairProgress &&
			after.Chunks.TrimPending == before.Chunks.TrimPending && after.Chunks.IndexIncomplete == before.Chunks.IndexIncomplete {
			schedule.stalled = stalled + 1
			if schedule.stalled >= 3 {
				return fmt.Errorf("ChunkDB maintenance pending without progress for %d passes: %s", schedule.stalled, formatChunkDBStats(after))
			}
		}
		logrus.Infof("ChunkDB maintenance pending, will resume next pass: %s", formatChunkDBStats(after))
		return nil
	}
	if !before.Chunks.IndexIncomplete && !before.Chunks.TrimPending && after.Storage.UsedSizeBytes >= s.UsedSizeBytes {
		return fmt.Errorf("ChunkDB GC made no net progress in %s: %s", time.Since(start), formatChunkDBStats(after))
	}
	logrus.Infof("ChunkDB GC completed in %s, before=%d bytes, after: %s", time.Since(start), s.UsedSizeBytes, formatChunkDBStats(after))
	return nil
}

func (mgr *manager) chunkDBCleanupWorker(interval time.Duration) {
	var schedule chunkDBSchedule
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-mgr.maintenanceCtx.Done():
			return
		case <-timer.C:
			err := mgr.maintainChunkDB(&schedule)
			delay := schedule.retry(interval, err)
			if err != nil && mgr.maintenanceCtx.Err() == nil {
				logrus.Warnf("ChunkDB maintenance failed, retrying in %s: %v", delay, err)
			}
			timer.Reset(delay)
		}
	}
}
