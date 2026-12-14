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

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/distillfs"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageconfig"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/oci"

	"github.com/inclusionAI/sandboxd/internal/keyedlock"
)

const DefaultHttpSockPath = "/var/run/image_mgr.sock"

// API_VERSION is included in daemon ID generation to ensure backward incompatible
// changes (e.g., config format changes) naturally obsolete old daemons via GC.
// Increment this version when making breaking changes to distill_fs config format.
const API_VERSION = "v2"

func generateOSSID(Endpoint, Bucket, Object string) string {
	cs := sha256.Sum256([]byte(API_VERSION + ":" + Endpoint + Bucket + Object))
	return hex.EncodeToString(cs[:])
}

func generateNydusID(imageURL string) string {
	cs := sha256.Sum256([]byte(API_VERSION + ":nydus:" + imageURL))
	return hex.EncodeToString(cs[:])
}

// HttpWorkerConfig holds the configuration for creating an HttpWorker.
type HttpWorkerConfig struct {
	Conversion  *conversion.Queue
	Manager     distillfs.Manager
	OCIManager  *oci.Manager
	NydusClient *nydus.RegistryClient
	NydusSuffix string
	DBPath      string // path to BoltDB mount store; empty to disable
}

func NewHttpWorker(cfg *HttpWorkerConfig) (*HttpWorker, error) {
	var mountStore *MountStore
	if cfg.DBPath != "" {
		var err error
		mountStore, err = OpenMountStore(cfg.DBPath)
		if err != nil {
			return nil, fmt.Errorf("failed to open mount store: %w", err)
		}
	}
	return &HttpWorker{
		ctx:         context.Background(),
		mgr:         cfg.Manager,
		ociMgr:      cfg.OCIManager,
		nydusClient: cfg.NydusClient,
		nydusSuffix: cfg.NydusSuffix,
		conversion:  cfg.Conversion,
		nydusCache:  NewNydusImageCache(),
		mountStore:  mountStore,
	}, nil
}

type HttpWorker struct {
	conversion  *conversion.Queue
	ctx         context.Context
	mgr         distillfs.Manager
	ociMgr      *oci.Manager
	nydusClient *nydus.RegistryClient
	nydusSuffix string
	nydusCache  *NydusImageCache
	mountStore  *MountStore

	nydusOperations keyedlock.Locks
	rootfsProbes    singleflight.Group
}

// Close releases resources held by the HttpWorker (e.g., mount store DB).
func (w *HttpWorker) Close() {
	if w.mountStore != nil {
		w.mountStore.Close()
	}
}

// SetContext sets the context for tracing (should be called after creation if tracing is enabled)
func (w *HttpWorker) SetContext(ctx context.Context) {
	w.ctx = ctx
}

func splitObject(object string) (string, string, error) {
	if object == "" {
		return "", "", fmt.Errorf("empty object")
	}
	if strings.HasSuffix(object, "/") {
		return "", "", fmt.Errorf("object should not end with '/'")
	}
	cleaned := path.Clean(object)
	if cleaned == "." || cleaned == "/" {
		return "", "", fmt.Errorf("invalid object: %s", object)
	}
	dir := path.Dir(cleaned)
	if dir == "." {
		dir = ""
	}
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	return prefix, path.Base(cleaned), nil
}

func (w *HttpWorker) MountOSS(req *OSSMountRequest) (*MountInfo, error) {
	// Generate daemon ID first for tracing
	daemonID := generateOSSID(req.Endpoint, req.Bucket, req.Object)

	// Start API timing
	timing, _ := StartAPITimedOperation(w.ctx, "api.MountOSS", daemonID)
	defer timing.End()

	// Stage 1: Parse and validate request
	stageStart := time.Now()
	prefix, name, err := splitObject(req.Object)
	if err != nil {
		timing.Fail(err)
		return nil, fmt.Errorf("invalid object: %w", err)
	}
	timing.Stage("parse_request", time.Since(stageStart))

	// Stage 2: Create daemon options
	stageStart = time.Now()
	opts := &distillfs.DaemonCreateOpt{
		ID:              daemonID,
		Name:            name,
		MountPoint:      req.MountPoint,
		ObjectPrefix:    prefix,
		Endpoint:        req.Endpoint,
		Bucket:          req.Bucket,
		AccessKeyID:     req.AccessKeyID,
		AccessKeySecret: req.AccessKeySecret,
	}
	logrus.Infof("%s %s %s has ID %s", req.Endpoint, req.Bucket, req.Object, opts.ID)
	logrus.WithFields(logrus.Fields{
		"daemon_id":   opts.ID,
		"mount_point": req.MountPoint,
		"source_type": "oss",
		"endpoint":    req.Endpoint,
		"bucket":      req.Bucket,
		"object":      req.Object,
	}).Info("mount path daemon info")
	timing.Stage("prepare_options", time.Since(stageStart))

	// Stage 3: Create daemon
	stageStart = time.Now()
	err = w.mgr.CreateDaemon(opts)
	if err != nil {
		timing.Fail(err)
		return nil, fmt.Errorf("failed to create daemon: %w", err)
	}
	logrus.Infof("daemon %s is ready to mount", opts.ID)
	timing.Stage("create_daemon", time.Since(stageStart))

	// Stage 4: Get daemon
	stageStart = time.Now()
	d := w.mgr.GetDaemon(opts.ID)
	if d == nil {
		err := fmt.Errorf("can't find daemon, id = %s", opts.ID)
		timing.Fail(err)
		return nil, err
	}
	info := &MountInfo{
		MountPoint: d.MountPoint(),
		FilePath:   filepath.Join(d.MountPoint(), d.Name()),
	}
	timing.Stage("get_daemon", time.Since(stageStart))

	// Stage 5: Mount daemon (this will have its own detailed timing)
	stageStart = time.Now()
	logrus.WithFields(logrus.Fields{
		"daemon_id":   opts.ID,
		"mount_point": d.MountPoint(),
		"source_type": "oss",
	}).Info("mount path begin daemon mount")
	if err = d.Mount(); err != nil {
		timing.Fail(err)
		return nil, fmt.Errorf("failed to mount %s: %w", opts.ID, err)
	}
	w.mgr.SetDaemonReferenced(opts.ID, true)
	logrus.WithFields(logrus.Fields{
		"daemon_id":   opts.ID,
		"mount_point": d.MountPoint(),
		"file_path":   info.FilePath,
		"source_type": "oss",
	}).Info("mount path daemon mount completed")
	timing.Stage("daemon_mount", time.Since(stageStart))

	return info, nil
}

func (w *HttpWorker) UnmountOSS(req *OSSUmountRequest) (*MountInfo, error) {
	// Generate daemon ID
	id := generateOSSID(req.Endpoint, req.Bucket, req.Object)

	// Start API timing
	timing, _ := StartAPITimedOperation(w.ctx, "api.UnmountOSS", id)
	defer timing.End()

	// Stage 1: Get daemon
	stageStart := time.Now()
	d := w.mgr.GetDaemon(id)
	if d == nil {
		err := fmt.Errorf("no daemon %s", id)
		timing.Fail(err)
		return nil, err
	}
	defer w.mgr.SetDaemonReferenced(id, false)
	timing.Stage("get_daemon", time.Since(stageStart))

	// Stage 2: Unmount daemon (this will have its own detailed timing)
	stageStart = time.Now()
	logrus.WithFields(logrus.Fields{
		"daemon_id":   id,
		"mount_point": d.MountPoint(),
		"source_type": "oss",
	}).Info("unmount path begin daemon unmount")
	err := d.Unmount()
	if err != nil {
		timing.Fail(err)
		return nil, fmt.Errorf("failed to umount daemon %s: %w", id, err)
	}
	logrus.WithFields(logrus.Fields{
		"daemon_id":   id,
		"mount_point": d.MountPoint(),
		"source_type": "oss",
	}).Info("unmount path daemon unmount completed")
	timing.Stage("daemon_unmount", time.Since(stageStart))

	return &MountInfo{MountPoint: d.MountPoint(), FilePath: filepath.Join(d.MountPoint(), d.Name())}, nil
}

func (w *HttpWorker) MountNydus(req *NydusMountRequest) (*MountInfo, error) {
	return w.mountNydusContext(w.ctx, req)
}

func (w *HttpWorker) mountNydusContext(ctx context.Context, req *NydusMountRequest) (*MountInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Generate daemon ID
	id := generateNydusID(req.ImageURL)

	// Start API timing
	timing, _ := StartAPITimedOperation(ctx, "api.MountNydus", id)
	defer timing.End()

	// Stage 1: Validate
	stageStart := time.Now()
	if w.nydusClient == nil {
		err := fmt.Errorf("nydus client is not initialized")
		timing.Fail(err)
		return nil, err
	}
	if req.ImageURL == "" {
		err := fmt.Errorf("image_url is required")
		timing.Fail(err)
		return nil, err
	}
	timing.Stage("validate_request", time.Since(stageStart))

	// Stage 2: Check if daemon already exists
	stageStart = time.Now()
	derived := ctx.Value(derivedNydusKey{}) == true
	d := w.mgr.GetDaemon(id)
	if saved, ok := ctx.Value(recoveryKey{}).(*MountRecord); ok && (d == nil || d.MountPoint() != saved.MountPoint) {
		return nil, fmt.Errorf("original daemon unavailable for %s", req.ImageURL)
	}
	if d != nil {
		if derived && !d.SupportsDerivedNydus() {
			err := fmt.Errorf("existing lazy mount cannot satisfy staged Nydus policy")
			timing.Fail(err)
			return nil, err
		}
		logrus.Infof("daemon %s for image %s already exists, reusing it", id, req.ImageURL)

		info := &MountInfo{
			MountPoint: d.MountPoint(),
		}
		timing.Stage("check_existing_daemon", time.Since(stageStart))

		// Mount if not already mounted
		stageStart = time.Now()
		var err error
		info.Env, info.ImageProcess, err = d.MountImageContext(ctx)
		if err != nil {
			timing.Fail(err)
			return nil, fmt.Errorf("failed to mount existing daemon %s: %w", id, err)
		}
		w.mgr.SetDaemonReferenced(id, true)
		timing.Stage("mount_existing_daemon", time.Since(stageStart))

		return info, nil
	}
	timing.Stage("check_existing_daemon", time.Since(stageStart))

	// Stage 3: Create daemon options
	stageStart = time.Now()
	opts := &distillfs.DaemonCreateOpt{
		ID:           id,
		Name:         strings.ReplaceAll(req.ImageURL, "/", "_"),
		MountPoint:   req.MountPoint,
		SourceType:   "nydus",
		DerivedNydus: derived,
		ImageURL:     req.ImageURL,
	}
	logrus.WithFields(logrus.Fields{
		"daemon_id":   opts.ID,
		"mount_point": req.MountPoint,
		"source_type": "nydus",
		"image_url":   req.ImageURL,
	}).Info("mount path daemon info")
	timing.Stage("prepare_options", time.Since(stageStart))

	// Stage 4: Create daemon (bootstrap download happens here)
	stageStart = time.Now()
	if err := w.mgr.CreateDaemon(opts); err != nil {
		timing.Fail(err)
		return nil, fmt.Errorf("failed to create daemon: %w", err)
	}
	logrus.Infof("daemon %s is ready to mount", opts.ID)
	timing.Stage("create_daemon", time.Since(stageStart))

	// Stage 5: Get daemon
	stageStart = time.Now()
	d = w.mgr.GetDaemon(opts.ID)
	if d == nil {
		err := fmt.Errorf("can't find daemon, id = %s", opts.ID)
		timing.Fail(err)
		return nil, err
	}

	info := &MountInfo{
		MountPoint: d.MountPoint(),
		FilePath:   "",
	}
	timing.Stage("get_daemon", time.Since(stageStart))

	// Stage 6: Mount daemon
	stageStart = time.Now()
	logrus.WithFields(logrus.Fields{
		"daemon_id":   opts.ID,
		"mount_point": d.MountPoint(),
		"source_type": "nydus",
		"image_url":   req.ImageURL,
	}).Info("mount path begin daemon mount")
	var err error
	info.Env, info.ImageProcess, err = d.MountImageContext(ctx)
	if err != nil {
		timing.Fail(err)
		return nil, fmt.Errorf("failed to mount %s: %w", opts.ID, err)
	}
	w.mgr.SetDaemonReferenced(opts.ID, true)
	logrus.WithFields(logrus.Fields{
		"daemon_id":   opts.ID,
		"mount_point": d.MountPoint(),
		"source_type": "nydus",
		"image_url":   req.ImageURL,
	}).Info("mount path daemon mount completed")
	timing.Stage("daemon_mount", time.Since(stageStart))

	return info, nil
}

func (w *HttpWorker) UnmountNydus(req *NydusUmountRequest) (*MountInfo, error) {
	// Generate daemon ID
	id := generateNydusID(req.ImageURL)

	// Start API timing
	timing, _ := StartAPITimedOperation(w.ctx, "api.UnmountNydus", id)
	defer timing.End()

	// Stage 1: Validate
	stageStart := time.Now()
	if req.ImageURL == "" {
		err := fmt.Errorf("image_url is required")
		timing.Fail(err)
		return nil, err
	}
	timing.Stage("validate_request", time.Since(stageStart))

	// Stage 2: Get daemon
	stageStart = time.Now()
	d := w.mgr.GetDaemon(id)
	if d == nil {
		err := fmt.Errorf("no daemon %s", id)
		timing.Fail(err)
		return nil, err
	}
	defer w.mgr.SetDaemonReferenced(id, false)
	timing.Stage("get_daemon", time.Since(stageStart))

	// Stage 3: Unmount daemon
	stageStart = time.Now()
	logrus.WithFields(logrus.Fields{
		"daemon_id":   id,
		"mount_point": d.MountPoint(),
		"source_type": "nydus",
		"image_url":   req.ImageURL,
	}).Info("unmount path begin daemon unmount")
	err := d.Unmount()
	if err != nil {
		timing.Fail(err)
		return nil, fmt.Errorf("failed to umount daemon %s: %w", id, err)
	}
	logrus.WithFields(logrus.Fields{
		"daemon_id":   id,
		"mount_point": d.MountPoint(),
		"source_type": "nydus",
		"image_url":   req.ImageURL,
	}).Info("unmount path daemon unmount completed")
	timing.Stage("daemon_unmount", time.Since(stageStart))

	return &MountInfo{MountPoint: d.MountPoint(), FilePath: ""}, nil
}

type nydusMountAttempt struct {
	mountPoint   string
	env          []string
	imageProcess *imageconfig.Process
	detected     bool
}

// tryMountNydus attempts to mount an image as Nydus format.
// Returns mount point on success, or error if image is not Nydus or mount fails.
func (w *HttpWorker) tryMountNydus(ctx context.Context, imageURL string) (nydusMountAttempt, error) {
	return w.mountNydusOnceContext(ctx, imageURL, func() (nydusMountAttempt, error) {
		// Recheck the cache under this image's cancelable operation lock.
		isNydus, found := w.nydusCache.Get(imageURL)
		// A daemon restart clears the format cache. Immutable mount records
		// identify the original provider even while the registry is offline.
		if !found && w.mountStore != nil {
			if _, err := name.NewDigest(imageURL); err == nil {
				record, err := w.mountStore.Get(imageURL)
				if err == nil && record != nil && record.ImageURL == imageURL {
					isNydus = record.MountType == "nydus" && record.NydusImageURL == imageURL
					found = isNydus || record.MountType == "oci"
				}
			}
		}
		if found {
			if !isNydus {
				return nydusMountAttempt{}, fmt.Errorf("not a Nydus image (cached)")
			}
			info, err := w.mountNydusContext(ctx, &NydusMountRequest{ImageURL: imageURL})
			if err != nil {
				return nydusMountAttempt{detected: true}, fmt.Errorf("failed to mount Nydus image: %w", err)
			}
			return nydusMountAttempt{mountPoint: info.MountPoint, env: info.Env, imageProcess: info.ImageProcess, detected: true}, nil
		}

		// Cache miss, fetch and check.
		logrus.Debugf("cache miss for %s, fetching from registry", imageURL)
		isNydus, err := w.nydusClient.ProbeImageFormat(ctx, imageURL, w.ociMgr.RegistryProxyURL())
		if err != nil {
			return nydusMountAttempt{}, fmt.Errorf("failed to check image format: %w", err)
		}
		w.nydusCache.Set(imageURL, isNydus)

		if !isNydus {
			return nydusMountAttempt{}, fmt.Errorf("not a Nydus image")
		}

		logrus.Infof("detected Nydus image at %s, routing to Nydus mount", imageURL)
		info, err := w.mountNydusContext(ctx, &NydusMountRequest{ImageURL: imageURL})
		if err != nil {
			return nydusMountAttempt{detected: true}, fmt.Errorf("failed to mount Nydus image: %w", err)
		}
		return nydusMountAttempt{mountPoint: info.MountPoint, env: info.Env, imageProcess: info.ImageProcess, detected: true}, nil
	})
}

func (w *HttpWorker) mountNydusOnce(imageURL string, fn func() (nydusMountAttempt, error)) (nydusMountAttempt, error) {
	return w.mountNydusOnceContext(context.Background(), imageURL, fn)
}

func (w *HttpWorker) mountNydusOnceContext(ctx context.Context, imageURL string, fn func() (nydusMountAttempt, error)) (nydusMountAttempt, error) {
	unlock, err := w.nydusOperations.Acquire(ctx, imageURL)
	if err != nil {
		return nydusMountAttempt{}, err
	}
	defer unlock()
	// The callback rechecks the format cache. Canceled leaders finish rollback
	// before releasing this image; a live follower can then retry independently.
	return fn()
}

func (w *HttpWorker) MountOCI(ctx context.Context, req *OCIMountRequest) (*OCIMountResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if w.ociMgr == nil {
		return nil, fmt.Errorf("oci manager is not initialized")
	}
	if req.ImageURL == "" {
		return nil, fmt.Errorf("image_url is required")
	}

	if saved, ok := ctx.Value(recoveryKey{}).(*MountRecord); ok {
		if req.ImageURL != saved.ImageURL && req.ImageURL != saved.NydusImageURL {
			return nil, fmt.Errorf("unexpected image in mount recovery")
		}
		return w.recoverMount(ctx, saved)
	}
	// Same-Pod legacy callers can reacquire an active tag directly. New
	// root and volume starts normally arrive here already pinned by digest.
	if w.nydusSuffix == conversion.NydusSuffix && !strings.Contains(req.ImageURL, "@") && w.mountStore != nil {
		record, err := w.mountStore.Get(req.ImageURL)
		if err != nil {
			return nil, err
		}
		if record != nil && record.MountType == "nydus" && w.mgr != nil {
			if d := w.mgr.GetDaemon(generateNydusID(record.NydusImageURL)); d != nil && d.IsAlive() && d.MountPoint() == record.MountPoint {
				restoreCtx, _, err := w.RecoverImage(ctx, req.ImageURL)
				if err != nil {
					return nil, err
				}
				return w.recoverMount(restoreCtx, record)
			}
		}
	}
	// Try to detect Nydus image if nydusClient is available
	if w.nydusClient != nil {
		// Try original URL
		if attempt, err := w.tryMountNydus(ctx, req.ImageURL); err == nil {
			if err := w.recordMount(req.ImageURL, "nydus", req.ImageURL, attempt.mountPoint); err != nil {
				return nil, err
			}
			return &OCIMountResponse{MountPath: attempt.mountPoint, Env: attempt.env, ImageProcess: attempt.imageProcess}, nil
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		} else if attempt.detected {
			logrus.WithError(err).Warnf("detected Nydus image for %s but Nydus mount failed, skip OCI fallback", req.ImageURL)
			return nil, err
		}

		// The compatibility path must not select an unverified sibling
		// from a stale format-cache entry. Managed mounts are digest-only.
		if w.nydusSuffix != "" && !strings.Contains(req.ImageURL, "@") && !strings.HasSuffix(req.ImageURL, w.nydusSuffix) {
			candidate := req.ImageURL + w.nydusSuffix
			if w.nydusSuffix == conversion.NydusSuffix {
				candidate = ""
				if w.mountStore != nil {
					plan, err := w.ResolveReadOnly(ctx, req.ImageURL)
					if err != nil {
						return nil, err
					}
					if plan.FallbackOCI != "" {
						candidate = plan.ImageURL
					}
				}
			}
			if candidate != "" {
				attemptCtx, cancel := OptionalNydusContext(ctx)
				attempt, err := w.tryMountNydus(attemptCtx, candidate)
				cancel()
				if err == nil {
					if err := w.recordMount(req.ImageURL, "nydus", candidate, attempt.mountPoint); err != nil {
						return nil, err
					}
					return &OCIMountResponse{MountPath: attempt.mountPoint, Env: attempt.env, ImageProcess: attempt.imageProcess}, nil
				}
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if attempt.detected {
					logrus.WithError(err).Warnf("optional Nydus mount %s failed, falling back to OCI %s", candidate, req.ImageURL)
				}
			}
		}
	}

	// Fallback to regular OCI mount flow.
	logrus.Infof("using OCI overlay mount for %s", req.ImageURL)
	mountPoint, envVars, imageProcess, err := w.ociMgr.MountImageConfigWithContext(ctx, req.ImageURL)
	if err != nil {
		return nil, err
	}
	if err := w.recordMount(req.ImageURL, "oci", "", mountPoint); err != nil {
		return nil, err
	}
	return &OCIMountResponse{MountPath: mountPoint, Env: envVars, ImageProcess: imageProcess}, nil
}

// ImageProcess resolves process metadata for an already mounted OCI or Nydus
// image. It is separate from MountOCI so old cached mounts need registry access
// only when a caller explicitly requests inherited image startup.
func (w *HttpWorker) ImageProcess(ctx context.Context, imageURL string) (*imageconfig.Process, error) {
	if imageURL == "" {
		return nil, fmt.Errorf("image_url is required")
	}
	useOCI := false
	if w.mountStore != nil {
		record, err := w.mountStore.Get(imageURL)
		if err != nil {
			return nil, fmt.Errorf("read image mount record for %s: %w", imageURL, err)
		}
		if record != nil && record.MountType == "nydus" {
			if w.mgr == nil {
				return nil, fmt.Errorf("distillfs manager is not initialized")
			}
			nydusImageURL := record.NydusImageURL
			if nydusImageURL == "" {
				nydusImageURL = imageURL
			}
			d := w.mgr.GetDaemon(generateNydusID(nydusImageURL))
			if d == nil {
				return nil, fmt.Errorf("Nydus daemon for image %s is unavailable", imageURL)
			}
			return d.ResolveImageProcess(ctx)
		}
		if record != nil && record.MountType != "oci" {
			return nil, fmt.Errorf("unsupported mount type %q for image %s", record.MountType, imageURL)
		}
		useOCI = record != nil
	}

	// The mount store is optional. When disabled, discover an active Nydus
	// daemon using the same original/suffix candidates as MountOCI.
	if !useOCI && w.mgr != nil {
		candidates := []string{imageURL}
		if w.nydusSuffix != "" {
			candidates = append(candidates, imageURL+w.nydusSuffix)
		}
		for _, candidate := range candidates {
			if d := w.mgr.GetDaemon(generateNydusID(candidate)); d != nil {
				return d.ResolveImageProcess(ctx)
			}
		}
	}
	if w.ociMgr == nil {
		return nil, fmt.Errorf("oci manager is not initialized")
	}
	return w.ociMgr.ImageProcessWithContext(ctx, imageURL)
}

// recordMount publishes a fresh acquisition only after its provider can
// be recovered. Adoption of live mounts never uses this rollback path.
func (w *HttpWorker) recordMount(imageURL, mountType, nydusImageURL, mountPoint string) error {
	if w.mountStore == nil {
		return nil
	}
	record := &MountRecord{
		ImageURL:      imageURL,
		MountType:     mountType,
		NydusImageURL: nydusImageURL,
		MountPoint:    mountPoint,
	}
	if err := w.mountStore.Put(imageURL, record); err != nil {
		// No record was published. Roll back through the known provider,
		// never through a lookup that could identify an older mount.
		var rollback error
		if mountType == "nydus" {
			_, rollback = w.UnmountNydus(&NydusUmountRequest{ImageURL: nydusImageURL})
		} else {
			rollback = w.ociMgr.UnmountImageWithContext(w.ctx, imageURL)
		}
		return errors.Join(fmt.Errorf("persist mount for %s: %w", imageURL, err), rollback)
	}
	return nil
}

func (w *HttpWorker) UnmountOCI(req *OCIUmountRequest) error {
	if w.ociMgr == nil {
		return fmt.Errorf("oci manager is not initialized")
	}
	if req.ImageURL == "" {
		return fmt.Errorf("image_url is required")
	}

	// Try mount store first for accurate routing
	if w.mountStore != nil {
		record, err := w.mountStore.Get(req.ImageURL)
		if err != nil {
			logrus.Warnf("failed to query mount store for %s: %v, falling back to legacy", req.ImageURL, err)
		} else if record != nil {
			switch record.MountType {
			case "nydus":
				logrus.Infof("mount store: image %s was mounted as Nydus (url=%s), unmounting via Nydus", req.ImageURL, record.NydusImageURL)
				_, err = w.UnmountNydus(&NydusUmountRequest{ImageURL: record.NydusImageURL})
			default:
				logrus.Infof("mount store: image %s was mounted as OCI, unmounting via OCI manager", req.ImageURL)
				err = w.ociMgr.UnmountImageWithContext(w.ctx, req.ImageURL)
			}
			if err != nil {
				return err
			}
			if delErr := w.mountStore.deleteReleased(record, w.nydusSuffix); delErr != nil {
				logrus.Errorf("failed to delete mount record for %s: %v", req.ImageURL, delErr)
			}
			return nil
		}
	}

	// Legacy fallback: no record found, use daemon lookup
	return w.unmountOCILegacy(req)
}

// unmountOCILegacy is the original UnmountOCI logic, used when no mount store record exists.
func (w *HttpWorker) unmountOCILegacy(req *OCIUmountRequest) error {
	// Check if this image was mounted as Nydus
	if w.nydusClient != nil {
		// Check original URL
		nydusID := generateNydusID(req.ImageURL)
		if d := w.mgr.GetDaemon(nydusID); d != nil {
			logrus.Infof("legacy: image %s was mounted as Nydus, unmounting via Nydus", req.ImageURL)
			defer w.mgr.SetDaemonReferenced(nydusID, false)
			return d.Unmount()
		}

		// Check with suffix if configured
		if w.nydusSuffix != "" {
			imageWithSuffix := req.ImageURL + w.nydusSuffix
			nydusIDWithSuffix := generateNydusID(imageWithSuffix)
			if d := w.mgr.GetDaemon(nydusIDWithSuffix); d != nil {
				logrus.Infof("legacy: image %s (with suffix) was mounted as Nydus, unmounting via Nydus", imageWithSuffix)
				defer w.mgr.SetDaemonReferenced(nydusIDWithSuffix, false)
				return d.Unmount()
			}
		}
	}

	// Fallback to OCI manager unmount.
	logrus.Infof("unmounting image %s via OCI manager", req.ImageURL)
	return w.ociMgr.UnmountImageWithContext(w.ctx, req.ImageURL)
}

func (w *HttpWorker) CleanupDaemon(req *CleanupDaemonRequest) error {
	if req.DaemonID == "" {
		return fmt.Errorf("daemon_id is required")
	}
	return w.mgr.CleanupDaemon(req.DaemonID)
}

func (w *HttpWorker) ListDaemons() ([]distillfs.DaemonInfo, error) {
	return w.mgr.ListDaemons(), nil
}

func (w *HttpWorker) ListMountedOCIImages() ([]string, error) {
	if w.ociMgr == nil {
		return nil, fmt.Errorf("oci manager is not initialized")
	}
	return w.ociMgr.ListMountedImageURLs()
}

func (w *HttpWorker) ListMountedOCIDetails() ([]oci.OciMountRecord, error) {
	if w.ociMgr == nil {
		return nil, fmt.Errorf("oci manager is not initialized")
	}
	return w.ociMgr.ListMountedDetails()
}

func (w *HttpWorker) prepareHttp() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/oss_mount", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("mount only support post method"))
			return
		}
		var req OSSMountRequest
		if err := json.NewDecoder(request.Body).Decode(&req); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("invalid oss mount request format"))
			return
		}
		start := time.Now()
		info, err := w.MountOSS(&req)
		logrus.Infof("do mount take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to mount, err = %s", err)))
			return
		}
		body, _ := json.Marshal(info)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})

	mux.HandleFunc("/oss_umount", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("unmount only support post method"))
			return
		}
		var req OSSUmountRequest
		if err := json.NewDecoder(request.Body).Decode(&req); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("invalid oss unmount request format"))
			return
		}
		start := time.Now()
		info, err := w.UnmountOSS(&req)
		logrus.Infof("do umount take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to unmount, err = %s", err)))
			return
		}
		body, _ := json.Marshal(info)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})

	mux.HandleFunc("/nydus_mount", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("nydus_mount only supports post method"))
			return
		}
		var req NydusMountRequest
		if err := json.NewDecoder(request.Body).Decode(&req); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("invalid nydus mount request format"))
			return
		}
		start := time.Now()
		info, err := w.mountNydusContext(request.Context(), &req)
		logrus.Infof("do nydus_mount take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to mount nydus image, err = %s", err)))
			return
		}
		body, _ := json.Marshal(info)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})

	mux.HandleFunc("/nydus_umount", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("nydus_umount only supports post method"))
			return
		}
		var req NydusUmountRequest
		if err := json.NewDecoder(request.Body).Decode(&req); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("invalid nydus unmount request format"))
			return
		}
		start := time.Now()
		info, err := w.UnmountNydus(&req)
		logrus.Infof("do nydus_umount take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to unmount nydus image, err = %s", err)))
			return
		}
		body, _ := json.Marshal(info)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})

	mux.HandleFunc("/oci_mount", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("oci_mount only supports post method"))
			return
		}
		var req OCIMountRequest
		if err := json.NewDecoder(request.Body).Decode(&req); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("invalid oci mount request format"))
			return
		}
		start := time.Now()
		resp, err := w.MountOCI(request.Context(), &req)
		logrus.Infof("do oci_mount take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to mount oci image, err = %s", err)))
			return
		}
		body, _ := json.Marshal(resp)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})

	mux.HandleFunc("/oci_umount", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("oci_umount only supports post method"))
			return
		}
		var req OCIUmountRequest
		if err := json.NewDecoder(request.Body).Decode(&req); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("invalid oci umount request format"))
			return
		}
		start := time.Now()
		err := w.UnmountOCI(&req)
		logrus.Infof("do oci_umount take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to umount oci image, err = %s", err)))
			return
		}
		writer.WriteHeader(http.StatusOK)
		writer.Write([]byte("ok"))
	})

	mux.HandleFunc("/cleanup_daemon", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("cleanup_daemon only supports post method"))
			return
		}
		var req CleanupDaemonRequest
		if err := json.NewDecoder(request.Body).Decode(&req); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("invalid cleanup daemon request format"))
			return
		}
		start := time.Now()
		err := w.CleanupDaemon(&req)
		logrus.Infof("do cleanup_daemon take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to cleanup daemon, err = %s", err)))
			return
		}
		writer.WriteHeader(http.StatusOK)
		writer.Write([]byte("ok"))
	})

	mux.HandleFunc("/list_daemons", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("list_daemons only supports GET method"))
			return
		}
		start := time.Now()
		daemons, err := w.ListDaemons()
		logrus.Infof("do list_daemons take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to list daemons, err = %s", err)))
			return
		}
		body, _ := json.Marshal(daemons)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})

	mux.HandleFunc("/list_oci_mounts", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("list_oci_mounts only supports GET method"))
			return
		}
		start := time.Now()
		imageURLs, err := w.ListMountedOCIImages()
		logrus.Infof("do list_oci_mounts take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to list oci mounts, err = %s", err)))
			return
		}
		body, _ := json.Marshal(map[string][]string{"image_urls": imageURLs})
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})

	mux.HandleFunc("/list_oci_mount_details", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusBadRequest)
			writer.Write([]byte("list_oci_mount_details only supports GET method"))
			return
		}
		start := time.Now()
		mounts, err := w.ListMountedOCIDetails()
		logrus.Infof("do list_oci_mount_details take %.6f s, err = %v", time.Since(start).Seconds(), err)
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
			writer.Write([]byte(fmt.Sprintf("failed to list oci mount details, err = %s", err)))
			return
		}
		body, _ := json.Marshal(map[string][]oci.OciMountRecord{"mounts": mounts})
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	})

	return mux
}

func (w *HttpWorker) ServeHttp(sockPath string) error {
	if sockPath == "" {
		return fmt.Errorf("empty socket path")
	}
	mux := w.prepareHttp()
	_, err := os.Stat(sockPath)
	if err == nil {
		os.Remove(sockPath)
	}
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("failed to create unix socket %s: %w", sockPath, err)
	}
	server := http.Server{
		Handler: mux,
	}
	return server.Serve(listener)
}

type HttpClient struct {
	clt *http.Client
}

func NewHttpClient(sockPath string) *HttpClient {
	if sockPath == "" {
		sockPath = DefaultHttpSockPath
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				dialer := net.Dialer{
					Timeout:   30 * time.Second,
					KeepAlive: 30 * time.Second,
				}
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	return &HttpClient{clt: client}
}

func (c *HttpClient) MountOSS(req *OSSMountRequest) (*MountInfo, error) {
	body, _ := json.Marshal(req)
	resp, err := c.clt.Post("http://unix/oss_mount", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to mount oss: %s, err: %v", req, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errMsg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to mount oss: %s, err: %s", req, string(errMsg))
	}
	mi := &MountInfo{}
	if err = json.NewDecoder(resp.Body).Decode(mi); err != nil {
		return nil, fmt.Errorf("invalid reply body format: %v", err)
	}
	return mi, nil
}

func (c *HttpClient) UmountOSS(req *OSSUmountRequest) error {
	body, _ := json.Marshal(req)
	resp, err := c.clt.Post("http://unix/oss_umount", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to umount oss: %s, err: %v", req, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errMsg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to umount oss: %s, err: %s", req, string(errMsg))
	}
	return nil
}

func (c *HttpClient) MountOCI(ctx context.Context, req *OCIMountRequest) (*OCIMountResponse, error) {
	body, _ := json.Marshal(req)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/oci_mount", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	resp, err := c.clt.Do(request)
	if err != nil {
		return nil, fmt.Errorf("failed to mount oci image: %s: %w", req, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errMsg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to mount oci image: %s, err: %s", req, string(errMsg))
	}
	var result OCIMountResponse
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("invalid reply body format: %v", err)
	}
	if result.MountPath == "" {
		return nil, fmt.Errorf("mount_path not found in response")
	}
	return &result, nil
}

func (c *HttpClient) UmountOCI(req *OCIUmountRequest) error {
	body, _ := json.Marshal(req)
	resp, err := c.clt.Post("http://unix/oci_umount", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to umount oci image: %s, err: %v", req, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errMsg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to umount oci image: %s, err: %s", req, string(errMsg))
	}
	return nil
}

func (c *HttpClient) CleanupDaemon(req *CleanupDaemonRequest) error {
	body, _ := json.Marshal(req)
	resp, err := c.clt.Post("http://unix/cleanup_daemon", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to cleanup daemon: %s, err: %v", req.DaemonID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errMsg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to cleanup daemon: %s, err: %s", req.DaemonID, string(errMsg))
	}
	return nil
}

func (c *HttpClient) ListDaemons() ([]distillfs.DaemonInfo, error) {
	resp, err := c.clt.Get("http://unix/list_daemons")
	if err != nil {
		return nil, fmt.Errorf("failed to list daemons, err: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errMsg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to list daemons, err: %s", string(errMsg))
	}
	var daemons []distillfs.DaemonInfo
	if err = json.NewDecoder(resp.Body).Decode(&daemons); err != nil {
		return nil, fmt.Errorf("invalid reply body format: %v", err)
	}
	return daemons, nil
}

func (c *HttpClient) ListMountedOCIImages() ([]string, error) {
	resp, err := c.clt.Get("http://unix/list_oci_mounts")
	if err != nil {
		return nil, fmt.Errorf("failed to list oci mounts, err: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errMsg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to list oci mounts, err: %s", string(errMsg))
	}
	var result struct {
		ImageURLs []string `json:"image_urls"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("invalid reply body format: %v", err)
	}
	return result.ImageURLs, nil
}

func (c *HttpClient) ListMountedOCIDetails() ([]oci.OciMountRecord, error) {
	resp, err := c.clt.Get("http://unix/list_oci_mount_details")
	if err != nil {
		return nil, fmt.Errorf("failed to list oci mount details, err: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		errMsg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to list oci mount details, err: %s", string(errMsg))
	}
	var result struct {
		Mounts []oci.OciMountRecord `json:"mounts"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("invalid reply body format: %v", err)
	}
	return result.Mounts, nil
}
