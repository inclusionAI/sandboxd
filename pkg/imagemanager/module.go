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

// Package imagemanager owns image and mount lifecycle state in-process.
package imagemanager

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/distillfs"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/oci"
)

// Config corresponds to the [plugin.image] sandboxd configuration section.
type Config struct {
	Conversion        conversion.Config
	RegistrySchemes   map[string]string // Trusted exact-authority policy derived from managed profiles.
	ManagementSocket  string            // Optional private Unix API for trusted runtime image preparation.
	OCIZeroRefTTL     string            // Empty uses 30m; zero disables OCI TTL GC only.
	ChunkDBSize       string            // ChunkDB map capacity; empty uses the distill-fs default.
	Root              string
	DistillFsBin      string
	OSSTemplate       string
	NydusTemplate     string
	NydusSuffix       string
	StageNydusBlobs   bool
	OSSAuthsPath      string
	RegistryAuthsPath string
	CgroupMemoryLimit string // human-readable: "512MiB" / "2GiB" / raw bytes; "0" / "" = no limit
	DisableCgroup     bool
}

// Module owns the in-process distillfs Manager, OCI manager and HttpWorker.
// Lifecycle:
//
//	cfg := imagemanager.Config{...}
//	mod, err := imagemanager.NewModule(cfg)
//	mod.Start()              // currently a no-op
//	svc := mod.Service()     // hand to sandboxd consumers (langrtmanager, imagemount)
//	... use svc ...
//	mod.Stop()
type Module struct {
	cfg        Config
	mgr        distillfs.Manager
	ociMgr     *oci.Manager
	worker     *api.HttpWorker
	conversion *conversion.Queue
	service    api.Service
	management *api.ManagementServer
	closedOnce sync.Once
	healthy    atomic.Bool
}

// NewModule mirrors the standalone main.go setup: registry/nydus client
// init, distillfs manager init, OCI manager init, then HttpWorker over the
// shared mount_records.db. Failure of any stage is fatal — sandboxd cannot
// run sandboxes without image-mount plumbing.
func NewModule(cfg Config) (_ *Module, retErr error) {
	if cfg.Root == "" {
		return nil, fmt.Errorf("imagemanager: Root is required")
	}
	if cfg.Conversion.Enabled && cfg.NydusSuffix != conversion.NydusSuffix {
		return nil, fmt.Errorf("imagemanager: image conversion requires nydus_suffix = %q", conversion.NydusSuffix)
	}
	zeroRefTTL, err := parseOCIZeroRefTTL(cfg.OCIZeroRefTTL)
	if err != nil {
		return nil, err
	}
	if cfg.DistillFsBin == "" {
		cfg.DistillFsBin = "/usr/local/bin/distill_fs"
	}

	cgroupMemoryLimit, err := parseMemorySize(cfg.CgroupMemoryLimit)
	if err != nil {
		return nil, fmt.Errorf("imagemanager: parse cgroup_memory_limit %q: %w", cfg.CgroupMemoryLimit, err)
	}

	var sharedRegistryClient *imageregistry.Client
	var nydusClient *nydus.RegistryClient
	if cfg.RegistryAuthsPath != "" || len(cfg.RegistrySchemes) > 0 {
		var rerr error
		sharedRegistryClient, rerr = imageregistry.NewClientWithRegistrySchemes(cfg.RegistryAuthsPath, cfg.RegistrySchemes)
		if rerr != nil {
			if len(cfg.RegistrySchemes) > 0 || cfg.Conversion.Enabled {
				return nil, fmt.Errorf("imagemanager: registry client: %w", rerr)
			}
			logrus.Warnf("imagemanager: registry client init failed (%v); proceeding without registry auth", rerr)
		} else {
			nydusClient = nydus.NewRegistryClientFromShared(sharedRegistryClient)
		}
	}

	queue, err := conversion.New(cfg.Conversion)
	if err != nil {
		return nil, fmt.Errorf("imagemanager: %w", err)
	}
	defer func() {
		if retErr != nil {
			queue.Close()
		}
	}()

	mgr, err := distillfs.NewManager(&distillfs.ManagerConfig{
		ChunkDBSize:       cfg.ChunkDBSize,
		StageNydusBlobs:   cfg.StageNydusBlobs,
		Context:           context.Background(),
		Root:              cfg.Root,
		OSSCfgPath:        cfg.OSSTemplate,
		NydusCfgPath:      cfg.NydusTemplate,
		BinPath:           cfg.DistillFsBin,
		NydusClient:       nydusClient,
		OSSAuthsPath:      cfg.OSSAuthsPath,
		RegistryAuthsPath: cfg.RegistryAuthsPath,
		CgroupMemoryLimit: cgroupMemoryLimit,
		DisableCgroup:     cfg.DisableCgroup,
	})
	if err != nil {
		return nil, fmt.Errorf("imagemanager: distillfs manager: %w", err)
	}

	ociMgr, err := oci.NewManagerWithZeroRefTTL(cfg.Root, cfg.NydusTemplate, zeroRefTTL, sharedRegistryClient)
	if err != nil {
		return nil, fmt.Errorf("imagemanager: oci manager: %w", err)
	}

	// Mount records stay in the image-manager root, separate from sandbox
	// lifecycle metadata.
	dbPath := filepath.Join(cfg.Root, "mount_records.db")
	worker, err := api.NewHttpWorker(&api.HttpWorkerConfig{
		Manager:     mgr,
		OCIManager:  ociMgr,
		NydusClient: nydusClient,
		NydusSuffix: cfg.NydusSuffix,
		Conversion:  queue,
		DBPath:      dbPath,
	})
	if err != nil {
		ociMgr.Close()
		return nil, fmt.Errorf("imagemanager: http worker: %w", err)
	}

	var shared api.Service = worker
	// Converted roots are acquired by digest and can share the same physical
	// image with a volume or a managed collection. Release only the last user.
	if cfg.ManagementSocket != "" || (nydusClient != nil && cfg.NydusSuffix == conversion.NydusSuffix) {
		shared = api.NewSharedOCIService(worker)
	}
	m := &Module{cfg: cfg, mgr: mgr, ociMgr: ociMgr, worker: worker, conversion: queue, service: shared}
	if cfg.ManagementSocket != "" {
		management, err := api.ListenManagement(cfg.ManagementSocket, shared, sharedRegistryClient)
		if err != nil {
			worker.Close()
			ociMgr.Close()
			return nil, fmt.Errorf("image management socket: %w", err)
		}
		m.management = management
	}
	m.healthy.Store(true)
	return m, nil
}

func parseOCIZeroRefTTL(value string) (time.Duration, error) {
	if value == "" {
		return oci.DefaultLayerZeroRefTTL, nil
	}
	ttl, err := time.ParseDuration(value)
	if err != nil || ttl < 0 {
		return 0, fmt.Errorf("imagemanager: oci_zero_ref_ttl must be a nonnegative duration, got %q", value)
	}
	return ttl, nil
}

// Service returns the in-process Service implementation, satisfying the
// 4-call-site sandboxd contract previously fronted by api.NewHttpClient().
func (m *Module) Service() api.Service { return m.service }

// Managed-image ownership shares ordinary rootfs reference counting.
func (m *Module) AcquireManagedImage(ctx context.Context, owner, image string) (*api.OCIMountResponse, error) {
	if m.management == nil {
		return nil, fmt.Errorf("managed image service unavailable")
	}
	return m.management.AcquireOwner(ctx, owner, image)
}

func (m *Module) ReleaseManagedImages(ctx context.Context, owner string) error {
	if m.management == nil {
		return fmt.Errorf("managed image service unavailable")
	}
	return m.management.ReleaseOwner(ctx, owner)
}

// Start currently has nothing to drive because the manager and worker start
// their background goroutines during NewModule.
func (m *Module) Start() error { return nil }

// ReconcileRecoveredDaemons removes distillfs daemons that were not claimed
// while sandbox filesystem state was restored.
func (m *Module) ReconcileRecoveredDaemons() error {
	return m.mgr.ReconcileRecoveredDaemons()
}

// Stop closes the worker (drains in-flight requests, persists mount state
// to mount_records.db) and the OCI manager (releases overlay mounts). It
// is safe to call multiple times; only the first call performs work.
func (m *Module) Stop() {
	m.closedOnce.Do(func() {
		m.healthy.Store(false)
		if m.management != nil {
			m.management.Close()
		}
		if m.worker != nil {
			m.worker.Close()
		}
		m.conversion.Close()
		if m.ociMgr != nil {
			m.ociMgr.Close()
		}
	})
}

// Healthy returns true while the module is constructed and not yet
// Stop()ped. A richer signal (e.g. distillfs daemon liveness aggregation)
// is left to a later iteration since Stop is the only well-defined unhealthy
// transition right now.
func (m *Module) Healthy() bool { return m.healthy.Load() }

// ParseCgroupMemoryLimit parses the independent distill-fs cgroup limit.
func ParseCgroupMemoryLimit(value string) (int64, error) {
	return parseMemorySize(value)
}

// parseMemorySize mirrors the helper in the standalone main.go so that the
// flag's accepted values ("512MiB", "2GiB", "1024", "") behave identically.
func parseMemorySize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	re := regexp.MustCompile(`(?i)^(\d+(?:\.\d+)?)\s*(B|KiB|MiB|GiB|TiB|KB|MB|GB|TB)$`)
	m := re.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("unsupported format, use e.g. 512MiB, 2GiB, or plain bytes")
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, err
	}
	var multiplier float64
	switch strings.ToUpper(m[2]) {
	case "B":
		multiplier = 1
	case "KIB":
		multiplier = 1024
	case "MIB":
		multiplier = 1024 * 1024
	case "GIB":
		multiplier = 1024 * 1024 * 1024
	case "TIB":
		multiplier = 1024 * 1024 * 1024 * 1024
	case "KB":
		multiplier = 1000
	case "MB":
		multiplier = 1000 * 1000
	case "GB":
		multiplier = 1000 * 1000 * 1000
	case "TB":
		multiplier = 1000 * 1000 * 1000 * 1000
	}
	return int64(val * multiplier), nil
}
