package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/inclusionAI/sandboxd/internal/managedlease"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/moby/sys/mountinfo"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const managedLifecycleVersion = 1

var managedOwnerKey = regexp.MustCompile(`^[a-f0-9]{64}-[a-f0-9]{32}$`)

// The managed root can be operator-supplied. Only reset sandboxd's own
// subdirectories, and never walk into a live export.
func resetImageCollections(root string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return fmt.Errorf("invalid image collection root")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if resolved == "/" {
		return fmt.Errorf("invalid image collection root")
	}
	root = resolved
	mounts, err := mountinfo.GetMounts(nil)
	if err != nil {
		return err
	}
	for _, m := range mounts {
		if strings.HasPrefix(m.Mountpoint, root+"/") {
			return fmt.Errorf("image collection still mounted at %s", m.Mountpoint)
		}
	}
	for _, part := range []string{"collections", "records", "guests", "owners", "pending", "leases", "retired"} {
		if err := os.RemoveAll(filepath.Join(root, part)); err != nil {
			return err
		}
	}
	return nil
}

func (h *sandboxService) managedLeases() managedlease.Store {
	return managedlease.Store{Root: h.config.ManagedRuntimeRoot}
}

func managedOwnerName(sandboxID string) string {
	hash := sha256.Sum256([]byte(sandboxID))
	return hex.EncodeToString(hash[:])
}

func (h *sandboxService) pinManagedOperation(ctx context.Context, id string) (func(), error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	path := filepath.Join(h.config.ManagedRuntimeRoot, "pending", hex.EncodeToString(nonce[:]))
	if err := h.managedLeases().Pin(ctx, id, path); err != nil {
		return nil, err
	}
	return func() {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			logrus.WithError(err).Warn("release managed operation lease")
		}
	}, nil
}

func (h *sandboxService) managedRecordForCollection(id string) (managedRecord, error) {
	var record managedRecord
	if !managedID.MatchString(id) {
		return record, fmt.Errorf("invalid managed collection identity")
	}
	data, err := os.ReadFile(filepath.Join(h.config.ManagedRuntimeRoot, "records", id+".json"))
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return record, err
	}
	if record.CollectionID != id {
		return record, fmt.Errorf("managed collection identity mismatch")
	}
	if record.LifecycleVersion != 0 && record.LifecycleVersion != managedLifecycleVersion {
		return record, fmt.Errorf("unsupported managed collection lifecycle")
	}
	return record, nil
}

func (h *sandboxService) claimManagedSandbox(ctx context.Context, sandboxID, id string) (string, func(), error) {
	if id == "" {
		return "", nil, nil
	}
	record, err := h.managedRecordForCollection(id)
	if err != nil {
		return "", nil, err
	}
	if record.LifecycleVersion != managedLifecycleVersion {
		return "", nil, nil
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", nil, err
	}
	owner := managedOwnerName(sandboxID) + "-" + hex.EncodeToString(nonce[:])
	path := filepath.Join(h.config.ManagedRuntimeRoot, "owners", owner)
	if err := h.managedLeases().Pin(ctx, id, path); err != nil {
		return "", nil, err
	}
	return owner, func() {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			logrus.WithError(err).Warn("release managed sandbox lease")
		}
	}, nil
}

func (h *sandboxService) releaseManagedSandbox(sandboxID, owner string) error {
	if h.config.ManagedRuntimeRoot == "" || owner == "" {
		return nil
	}
	if !managedOwnerKey.MatchString(owner) || !strings.HasPrefix(owner, managedOwnerName(sandboxID)+"-") {
		return fmt.Errorf("invalid managed sandbox owner")
	}
	err := os.Remove(filepath.Join(h.config.ManagedRuntimeRoot, "owners", owner))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Recovery only reattaches existing mounts. Checkpoints also need the
// source of an unmounted chain so the guest can retry its first use.
func (h *sandboxService) collectionImages(id string, checkpoint bool) (map[string]api.DinDMount, error) {
	if _, err := os.Stat(filepath.Join(h.config.ManagedRuntimeRoot, "collections", id, ".metadata", "plan.json")); err == nil {
		return nil, fmt.Errorf("legacy image collection %s must be drained before upgrade", id)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	images, err := h.imageMod.DinDImages(id, checkpoint)
	if err != nil {
		return nil, err
	}
	for chain, image := range images {
		if !image.Pending {
			continue
		}
		mounted, err := mountinfo.Mounted(h.exportPath(id, chain))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		switch {
		case checkpoint && mounted:
			images[chain] = api.DinDMount{Source: image.Source, Backend: image.Backend}
		case checkpoint:
			images[chain] = api.DinDMount{Source: image.Source, Tag: image.Tag, Referrers: image.Referrers}
		case !mounted:
			delete(images, chain)
		}
	}
	return images, nil
}

func (h *sandboxService) collectManagedCollection(ctx context.Context, id string) (bool, error) {
	record, err := h.managedRecordForCollection(id)
	if err != nil {
		return false, err
	}
	if record.LifecycleVersion != managedLifecycleVersion {
		return false, nil
	} // Legacy ownership is unknown.
	// A cheap positive-reference hint avoids waiting behind active preparations.
	// The retirement lock rechecks the count before any destructive operation.
	info, err := os.Lstat(filepath.Join(h.config.ManagedRuntimeRoot, "leases", id))
	if err != nil {
		return false, err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return false, nil
	}
	return h.managedLeases().Collect(ctx, id, func() error {
		collection := filepath.Join(h.config.ManagedRuntimeRoot, "collections", id)
		// Include exports left by an interrupted prepare before the final database update.
		// The private collection lock has already drained broker operations. Read
		// mount metadata only: never enumerate or recurse through a ROFS root.
		mounts, err := mountinfo.GetMounts(nil)
		if err != nil {
			return err
		}
		for _, mount := range mounts {
			if strings.HasPrefix(mount.Mountpoint, collection+"/") {
				name := strings.TrimPrefix(mount.Mountpoint, collection+"/")
				if len(name) != 64 {
					return fmt.Errorf("unknown mount in managed collection")
				}
				if _, err := hex.DecodeString(name); err != nil {
					return fmt.Errorf("unknown mount in managed collection")
				}
			}
		}
		for _, mount := range mounts {
			if strings.HasPrefix(mount.Mountpoint, collection+"/") {
				if err := unix.Unmount(mount.Mountpoint, 0); err != nil && err != unix.EINVAL && err != unix.ENOENT {
					return err
				}
			}
		}
		if err := unix.Unmount(collection, 0); err != nil && err != unix.EINVAL && err != unix.ENOENT {
			return err
		}
		if h.imageMod == nil {
			return fmt.Errorf("managed image service unavailable")
		}
		if err := h.imageMod.ReleaseManagedImages(ctx, id); err != nil {
			return err
		}
		// Unmounts and provider release must all succeed before capability and
		// metadata deletion. A partial failure remains tombstoned for retry.
		for _, path := range []string{collection, filepath.Join(h.config.ManagedRuntimeRoot, "guests", id)} {
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		}
		return os.Remove(filepath.Join(h.config.ManagedRuntimeRoot, "records", id+".json"))
	})
}

// Reconcile live owners before accepting new requests.
func (h *sandboxService) recoverManagedCollections(ctx context.Context) error {
	if h.config.ManagedRuntimeRoot == "" {
		return nil
	}
	known := map[string]bool{}
	liveCollections := map[string]bool{}
	for _, sandbox := range h.sandboxManager.List() {
		if sandbox != nil && sandbox.Metadata != nil {
			if id := sandbox.Metadata.Labels[managedCollectionLabel]; id != "" {
				liveCollections[id] = true
				record, err := h.managedRecordForCollection(id)
				if err != nil {
					return err
				}
				if record.LifecycleVersion == managedLifecycleVersion {
					owner := sandbox.Metadata.Labels[managedOwnerLabel]
					if !managedOwnerKey.MatchString(owner) || !strings.HasPrefix(owner, managedOwnerName(sandbox.Metadata.ID)+"-") {
						return fmt.Errorf("missing managed runtime owner identity")
					}
					known[owner] = true
					path := filepath.Join(h.config.ManagedRuntimeRoot, "owners", owner)
					if err := h.managedLeases().VerifyPin(ctx, id, path); os.IsNotExist(err) {
						if err := h.managedLeases().Pin(ctx, id, path); err != nil {
							return err
						}
					} else if err != nil {
						return err
					}
				}
			}
		}
	}
	for _, part := range []string{"owners", "pending"} {
		entries, err := os.ReadDir(filepath.Join(h.config.ManagedRuntimeRoot, part))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				return fmt.Errorf("invalid managed lease entry")
			}
			if part == "pending" || !known[entry.Name()] {
				if err := os.Remove(filepath.Join(h.config.ManagedRuntimeRoot, part, entry.Name())); err != nil {
					return err
				}
			}
		}
	}
	entries, err := os.ReadDir(filepath.Join(h.config.ManagedRuntimeRoot, "records"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !managedID.MatchString(id) {
			continue
		}
		record, err := h.managedRecordForCollection(id)
		if err != nil {
			return err
		}
		if record.LifecycleVersion != managedLifecycleVersion {
			continue
		}
		collected, err := h.collectManagedCollection(ctx, id)
		if err != nil {
			return err
		}
		if collected {
			continue
		}
		lease, err := h.managedLeases().Lock(ctx, id, false)
		if err != nil {
			return err
		}
		if err := h.recoverManagedCollectionRoot(id, liveCollections[id]); err != nil {
			lease.Close()
			return err
		}
		images, err := h.collectionImages(id, false)
		if err != nil {
			lease.Close()
			return err
		}
		for chain, image := range images {
			if image.Pending {
				err = h.prepareDinD(ctx, id, chain, h.config.ManagedRuntimeProfiles[record.Profile], liveCollections[id])
			} else {
				err = h.bindManagedImage(ctx, id, chain, image.Backend, liveCollections[id])
			}
			if err != nil {
				lease.Close()
				return err
			}
		}
		lease.Close()
	}
	return nil
}

func (h *sandboxService) recoverManagedCollectionRoot(id string, live bool) error {
	root := filepath.Join(h.config.ManagedRuntimeRoot, "collections", id)
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("managed collection storage is unavailable")
	}
	mounts, err := mountinfo.GetMounts(nil)
	if err != nil {
		return err
	}
	mounted := false
	for _, mount := range mounts {
		if mount.Mountpoint == root {
			mounted = true
			for _, option := range strings.Fields(mount.Optional) {
				if strings.HasPrefix(option, "shared:") {
					return nil
				}
			}
		}
	}
	if live {
		return fmt.Errorf("live managed collection has no shared export root; refusing replacement")
	}
	if !mounted {
		if err := unix.Mount(root, root, "", unix.MS_BIND, ""); err != nil {
			return err
		}
	}
	return unix.Mount("", root, "", unix.MS_SHARED, "")
}

func (h *sandboxService) exportPath(id, chain string) string {
	return filepath.Join(h.config.ManagedRuntimeRoot, "collections", id, strings.TrimPrefix(chain, "sha256:"))
}

func (h *sandboxService) bindManagedImage(ctx context.Context, id, chain, backend string, live bool) error {
	mount, err := h.imageMod.AcquireManagedImage(ctx, id, backend)
	if err != nil {
		return err
	}
	source := mount.MountPath
	destination := h.exportPath(id, chain)
	mounts, err := mountinfo.GetMounts(nil)
	if err != nil {
		return err
	}
	var from, to *mountinfo.Info
	for _, mount := range mounts {
		if mount.Mountpoint == source {
			from = mount
		}
		if mount.Mountpoint == destination {
			to = mount
		}
	}
	if from == nil {
		return fmt.Errorf("recovered managed ROFS is not mounted")
	}
	if to != nil && from.Major == to.Major && from.Minor == to.Minor && from.Root == to.Root {
		if strings.Contains(","+to.Options+",", ",ro,") {
			return nil
		}
		// The process may have stopped between bind and read-only remount.
		return unix.Mount("", destination, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, "")
	}
	if live {
		return fmt.Errorf("live managed collection has a stale export; refusing replacement")
	}
	if to != nil {
		if err := unix.Unmount(destination, 0); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(destination, 0755); err != nil {
		return err
	}
	if err := unix.Mount(source, destination, "", unix.MS_BIND, ""); err != nil {
		_ = os.Remove(destination)
		return err
	}
	if err := unix.Mount("", destination, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""); err != nil {
		if unmountErr := unix.Unmount(destination, 0); unmountErr != nil {
			return errors.Join(err, unmountErr)
		}
		_ = os.Remove(destination)
		return err
	}
	return nil
}

func (h *sandboxService) startDeferredCleanup() {
	h.managedGCCancel = make(chan struct{})
	h.managedGCWait.Add(1)
	go func() {
		defer h.managedGCWait.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-h.managedGCCancel:
				return
			case <-ticker.C:
				h.reapFailedXPUStarts()
				if h.config.ManagedRuntimeRoot == "" {
					continue
				}
				entries, err := os.ReadDir(filepath.Join(h.config.ManagedRuntimeRoot, "records"))
				if err != nil {
					continue
				}
				for _, entry := range entries {
					select {
					case <-h.managedGCCancel:
						return
					default:
					}
					id := strings.TrimSuffix(entry.Name(), ".json")
					if !managedID.MatchString(id) {
						continue
					}
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					_, err := h.collectManagedCollection(ctx, id)
					cancel()
					if err != nil {
						logrus.WithError(err).WithField("collection_id", id).Warn("managed image collection cleanup deferred")
					}
				}
			}
		}
	}()
}

func (h *sandboxService) reapFailedXPUStarts() {
	pending := sandbox.ListFilterByLabels(map[string]string{xpuStartPendingLabel: "true"})
	for _, attempt := range h.sandboxManager.List(pending) {
		select {
		case <-h.managedGCCancel:
			return
		default:
		}
		if err := h.deleteSandboxAttempt(context.Background(), attempt.Metadata.ID, attempt); err != nil {
			logrus.WithError(err).WithField("sandbox_id", attempt.Metadata.ID).Warn("XPU start cleanup deferred")
		}
	}
}
