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
	"strings"
	"syscall"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/managedlease"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/moby/sys/mountinfo"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

const dindLifecycleVersion = 3

var dindManagedSubdirs = []string{"records", "leases", "collections", "retired", "owners", "pending"}

func validateDinDStatePath(root string) error {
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
	if resolved != root {
		return fmt.Errorf("image collection root contains a symlink")
	}
	return nil
}

func validateDinDRecords(root string) error {
	entries, err := os.ReadDir(filepath.Join(root, "records"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !collectionIDPattern.MatchString(id) {
			return fmt.Errorf("unknown entry in DinD records directory")
		}
		if _, err := readDinDRecord(root, id); err != nil {
			return err
		}
	}
	return nil
}

// Resolve Pending before the resource pools, filesystem restore and ACL
// reconciliation decide which sandbox IDs still own resources.
func (h *sandboxService) recoverPendingDinDStarts(ctx context.Context) error {
	root := h.config.DinDStateRoot()
	pending := filepath.Join(root, "pending")
	entries, err := os.ReadDir(pending)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, part := range []string{"pending", "records", "leases", "owners"} {
		if err := validateDinDStatePath(filepath.Join(root, part)); err != nil {
			return err
		}
	}
	for _, entry := range entries {
		id, nonce, ok := strings.Cut(entry.Name(), ".")
		if !ok || (nonce != "release" && !collectionIDPattern.MatchString(nonce)) {
			return fmt.Errorf("unknown pending DinD reference")
		}
		record, err := readDinDRecord(root, id)
		if err != nil {
			return err
		}
		path := filepath.Join(pending, entry.Name())
		if err := h.dindLeases().VerifyPin(ctx, id, path); err != nil {
			return err
		}
		// Delete can overlap the last Start unpin. Its release pin sorts
		// after every hex nonce, and supersedes the matching Start.
		release := h.dindReleasePath(id)
		if _, err := os.Lstat(release); path != release && !os.IsNotExist(err) {
			if err := h.dindLeases().VerifyPin(ctx, id, release); err != nil {
				return err
			}
		} else if err := h.resolveDinDPending(ctx, record, path, true); err != nil {
			return fmt.Errorf("recover pending DinD sandbox %s: %w", record.SandboxID, err)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

func (h *sandboxService) dindReleasePath(id string) string {
	return filepath.Join(h.config.DinDStateRoot(), "pending", id+".release")
}

func (h *sandboxService) completeDinDDelete(ctx context.Context, sandboxID, id string) error {
	record, err := h.dindRecordForCollection(id)
	if err != nil {
		return err
	}
	if record.SandboxID != sandboxID {
		return fmt.Errorf("conflicting DinD sandbox identity")
	}
	// Only this process knows which leases it has yet to return. Remove
	// each success immediately. Keep the empty entry until cleanup finishes
	// so a missing pin cannot send a retry back to the old spec.
	if pending, ok := h.dindPendingReturns.Load(id); ok {
		remaining := pending.(map[string]string)
		for name, lease := range remaining {
			if err := h.releaseStartResource(name, lease); err != nil {
				return fmt.Errorf("release DinD resource %s: %w", name, err)
			}
			delete(remaining, name)
		}
	}
	if err := h.resolveDinDPending(ctx, record, h.dindReleasePath(id), false); err != nil {
		return err
	}
	if err := os.Remove(h.dindReleasePath(id)); err != nil {
		return err
	}
	h.dindPendingReturns.Delete(id)
	h.aclStartingOwners.Delete(sandboxID)
	h.sandboxManager.Delete(sandboxID)
	return nil
}

// Delete pins after runtime, filesystem and ACL teardown, before pool returns.
// Finish it before pool recovery so stale specs cannot reclaim returned leases.
func (h *sandboxService) resolveDinDPending(ctx context.Context, record dindRecord, pending string, beforeRestore bool) error {
	releasing := pending == h.dindReleasePath(record.CollectionID)
	id := record.SandboxID
	dir := h.ownerDirectory(id)
	bundle := filepath.Join(h.config.RootDir, "containers", id)
	for _, parent := range []string{dir, bundle} {
		if err := validateDinDStatePath(parent); err != nil {
			return err
		}
	}
	metaPath := filepath.Join(bundle, config.SandboxMetaFile)
	meta := &runtime.SandboxMetadata{ID: id, RuntimeHandler: config.RuntimeNameRunsc}
	data, err := os.ReadFile(metaPath)
	if err == nil {
		if err := proto.Unmarshal(data, meta); err != nil {
			return err
		}
		if releasing {
			if meta.ID != id || meta.RuntimeHandler != config.RuntimeNameRunsc || meta.DindCollectionID != record.CollectionID {
				return fmt.Errorf("conflicting DinD deletion identity")
			}
		} else if meta.DindCollectionID == record.CollectionID {
			_, err := h.dindOwnerPin(ctx, id, meta)
			return err
		} else if meta.ID != id || meta.RuntimeHandler != config.RuntimeNameRunsc || meta.DindCollectionID != "" || meta.Labels[xpuStartPendingLabel] != "true" {
			// Only XPU publishes metadata before runsc writes the spec.
			return fmt.Errorf("conflicting DinD sandbox metadata")
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// A crash can interrupt the handoff after mkdir or link. Check the
	// attempt-specific link and reject unknown references before changing it.
	owners, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	owner := filepath.Join(dir, record.ownerFile())
	if len(owners) != 0 {
		if len(owners) != 1 || owners[0].Name() != record.ownerFile() {
			return fmt.Errorf("conflicting DinD sandbox ownership")
		}
		if err := h.dindLeases().VerifyPin(ctx, record.CollectionID, owner); err != nil {
			return err
		}
	}
	var spec *svc.Spec
	if !releasing {
		info, err := os.Lstat(pending)
		if err != nil {
			return err
		}
		if uint64(info.Sys().(*syscall.Stat_t).Nlink) != uint64(2+len(owners)) {
			return fmt.Errorf("interrupted DinD start has an unknown reference")
		}
	}
	// Only a verified attempt that still owns its bundle can have crashed
	// before the TAP return. Live retries must use dindPendingReturns.
	if !releasing || (beforeRestore && len(owners) == 1 && meta.DindCollectionID == record.CollectionID) {
		spec, err = svc.LoadSpec(filepath.Join(bundle, config.SandboxSpecFile))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if releasing || spec == nil {
		state := filepath.Join(h.config.RootDir, config.RuntimeNameRunsc, id+"_sandbox:"+id+".state")
		if _, err := os.Lstat(state); !os.IsNotExist(err) {
			return fmt.Errorf("cannot exclude a live DinD runtime")
		}
		if releasing && spec != nil {
			lease := spec.Annotations[config.ResourceAnnotationKeyPrefix+config.ResourceNameInterface]
			if err := networkmanager.RetireTAPBeforeRestore(h.store, lease); err != nil {
				return fmt.Errorf("recover DinD TAP return: %w", err)
			}
		}
		if len(owners) != 0 {
			if err := h.releaseDinDOwner(ctx, record.CollectionID, owner); err != nil {
				return err
			}
		} else if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
			return err
		}
		if releasing {
			// A final Start pin may still be in flight. Remove its OCI bind
			// evidence before dropping the release pin so it cannot republish.
			for _, path := range []string{filepath.Join(bundle, config.SandboxSpecFile), metaPath} {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
		return nil
	}

	// runsc may already be live. Only its exact collection bind ties this
	// bundle to Pending. Publish enough identity for normal recovery and
	// Delete, which obtain the allocated resources from config.json.
	collection := filepath.Join(h.config.DinDStateRoot(), "collections", record.CollectionID)
	for _, mount := range spec.Mounts {
		if mount.Type != "bind" || mount.Destination != dindImagesTarget || mount.Source != collection {
			continue
		}
		if len(owners) == 0 {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return err
			}
			if err := h.dindLeases().Pin(ctx, record.CollectionID, owner); err != nil {
				return err
			}
		}
		meta.DindCollectionID = record.CollectionID
		data, err := proto.Marshal(meta)
		if err != nil {
			return err
		}
		return util.AtomicWriteFile(metaPath, data, 0600)
	}
	return fmt.Errorf("unresolved DinD sandbox bundle")
}

// resetImageCollections clears only sandboxd-managed local DinD subdirectories
// on a confirmed Pod replacement once no active mounts remain.
// Unrelated files in a custom DinD root are preserved.
func resetImageCollections(root, sandboxRoot string, changedPod bool) error {
	if err := validateDinDStatePath(root); err != nil {
		return err
	}
	anyPart := false
	hasState := false
	for _, part := range dindManagedSubdirs {
		partPath := filepath.Join(root, part)
		info, err := os.Lstat(partPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("invalid DinD %s directory", part)
		}
		anyPart = true
		entries, err := os.ReadDir(partPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			hasState = true
		}
	}
	if !anyPart {
		return nil
	}
	if hasState && !changedPod {
		return fmt.Errorf("existing DinD state without confirmed previous Pod identity")
	}
	mounts, err := mountinfo.GetMounts(nil)
	if err != nil {
		return err
	}
	for _, m := range mounts {
		for _, part := range dindManagedSubdirs {
			if pathAtOrBelow(m.Mountpoint, filepath.Join(root, part)) {
				return fmt.Errorf("DinD state still mounted at %s", m.Mountpoint)
			}
		}
		if hasState && strings.HasPrefix(m.Mountpoint, sandboxRoot+"/") {
			return fmt.Errorf("DinD state still mounted at %s", m.Mountpoint)
		}
	}
	for _, part := range dindManagedSubdirs {
		if err := os.RemoveAll(filepath.Join(root, part)); err != nil {
			return err
		}
	}
	return nil
}

func (h *sandboxService) dindLeases() managedlease.Store {
	return managedlease.Store{Root: h.config.DinDStateRoot()}
}

func dindOwnerName(sandboxID string) string {
	hash := sha256.Sum256([]byte(sandboxID))
	return hex.EncodeToString(hash[:])
}

func (h *sandboxService) pinDinDOperation(ctx context.Context, id string, publish func() error) (func(), error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	path := filepath.Join(h.config.DinDStateRoot(), "pending", id+"."+hex.EncodeToString(nonce[:]))
	if err := h.dindLeases().PinAfter(ctx, id, path, publish); err != nil {
		return nil, err
	}
	return func() {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			logrus.WithError(err).Warn("release DinD operation lease")
		}
	}, nil
}

func (h *sandboxService) dindRecordForCollection(id string) (dindRecord, error) {
	return readDinDRecord(h.config.DinDStateRoot(), id)
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func readDinDRecord(root, id string) (dindRecord, error) {
	var record dindRecord
	if !collectionIDPattern.MatchString(id) {
		return record, fmt.Errorf("invalid DinD collection identity")
	}
	path := filepath.Join(root, "records", id+".json")
	info, err := os.Lstat(path)
	if err != nil {
		return record, err
	}
	if !info.Mode().IsRegular() {
		return record, fmt.Errorf("invalid DinD collection record")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return record, err
	}
	if record.CollectionID != id {
		return record, fmt.Errorf("DinD collection identity mismatch")
	}
	if record.LifecycleVersion != dindLifecycleVersion {
		return record, fmt.Errorf("drain legacy or unsupported DinD collections with the originating sandboxd")
	}
	if !config.IsValidSandboxID(record.SandboxID) || record.TenantID == "" || !validSHA256(record.LayoutDigest) || !validSHA256(record.TokenSHA256) {
		return record, fmt.Errorf("incomplete DinD collection record")
	}
	return record, nil
}

// A collection belongs to one attempt. Its random ID makes the owner path
// unique across retries of the same sandbox ID.
func (r dindRecord) ownerFile() string {
	return dindOwnerName(r.SandboxID) + "-" + r.CollectionID
}

func (h *sandboxService) ownerDirectory(sandboxID string) string {
	return filepath.Join(h.config.DinDStateRoot(), "owners", dindOwnerName(sandboxID))
}

func (h *sandboxService) claimDinDSandbox(ctx context.Context, record *dindRecord) (func(), error) {
	dir := h.ownerDirectory(record.SandboxID)
	// Each attempt has an exclusive owner directory until deletion completes.
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, record.ownerFile())
	if err := h.dindLeases().Pin(ctx, record.CollectionID, path); err != nil {
		return nil, errors.Join(err, os.Remove(dir))
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := h.releaseDinDOwner(ctx, record.CollectionID, path); err != nil {
			logrus.WithError(err).Warn("release DinD sandbox lease")
		}
	}, nil
}

// Delete failed, so the runtime may outlive Start and its request context.
func (h *sandboxService) retainDinDStart(meta *runtime.SandboxMetadata, record *dindRecord) error {
	if meta.DindCollectionID == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := h.claimDinDSandbox(ctx, record); err != nil {
			return err
		}
		meta.DindCollectionID = record.CollectionID
	}
	return h.sandboxManager.StoreMetadata(meta.ID, meta)
}

func (h *sandboxService) releaseDinDOwner(ctx context.Context, id, path string) error {
	if path == "" {
		return nil
	}
	if err := h.dindLeases().VerifyPin(ctx, id, path); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return os.Remove(filepath.Dir(path))
}

// The private metadata, collection record and hard link must agree before an
// attempt can capture or release a collection. Caller labels are opaque.
func (h *sandboxService) dindOwnerPin(ctx context.Context, sandboxID string, meta *runtime.SandboxMetadata) (string, error) {
	if meta == nil || meta.ID != sandboxID {
		return "", fmt.Errorf("missing or conflicting sandbox metadata identity")
	}
	id := meta.DindCollectionID
	if h.config.DinDStateRoot() == "" {
		if id != "" {
			return "", fmt.Errorf("missing DinD state root")
		}
		return "", nil
	}
	dir := h.ownerDirectory(meta.ID)
	if id == "" {
		if _, err := os.Lstat(dir); os.IsNotExist(err) {
			return "", nil
		} else if err != nil {
			return "", err
		}
		return "", fmt.Errorf("DinD owner has no matching sandbox metadata")
	}
	record, err := h.dindRecordForCollection(id)
	if err != nil {
		return "", err
	}
	if record.SandboxID != meta.ID || meta.RuntimeHandler != config.RuntimeNameRunsc {
		return "", fmt.Errorf("conflicting DinD sandbox ownership")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("invalid DinD owner directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if len(entries) != 1 || entries[0].Name() != record.ownerFile() {
		return "", fmt.Errorf("ambiguous DinD sandbox ownership")
	}
	path := filepath.Join(dir, record.ownerFile())
	return path, h.dindLeases().VerifyPin(ctx, id, path)
}

// Recovery only reattaches existing mounts. Checkpoints also need the
// source of an unmounted chain so the guest can retry its first use.
func (h *sandboxService) collectionImages(id string, checkpoint bool) (map[string]api.DinDMount, error) {
	if _, err := os.Stat(filepath.Join(h.config.DinDStateRoot(), "collections", id, ".metadata", "plan.json")); err == nil {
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

func (h *sandboxService) collectDinDCollection(ctx context.Context, id string) (bool, error) {
	record, err := h.dindRecordForCollection(id)
	if err != nil {
		return false, err
	}
	// A cheap positive-reference hint avoids waiting behind active preparations.
	// The retirement lock rechecks the count before any destructive operation.
	info, err := os.Lstat(filepath.Join(h.config.DinDStateRoot(), "leases", id))
	if err != nil {
		return false, err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return false, nil
	}
	// A substituted owner file must not allow retirement.
	if _, err := os.Lstat(filepath.Join(h.ownerDirectory(record.SandboxID), record.ownerFile())); !os.IsNotExist(err) {
		return false, fmt.Errorf("DinD owner exists without matching collection reference")
	}
	// A missing hard link cannot prove that a tracked attempt has exited.
	if h.sandboxManager != nil {
		if sb, err := h.sandboxManager.Get(record.SandboxID); err == nil {
			current := sb.Metadata.GetDindCollectionID()
			if current == id {
				return false, fmt.Errorf("tracked sandbox has a missing DinD ownership reference")
			}
			if current == "" {
				// A plain sandbox can reuse the physical ID before GC. Check
				// its persisted spec before treating it as a different attempt.
				spec, err := svc.LoadSpec(filepath.Join(sb.PATH, config.SandboxSpecFile))
				if err != nil {
					return false, fmt.Errorf("verify replacement sandbox spec for %s: %w", record.SandboxID, err)
				}
				if spec.Linux == nil {
					return false, fmt.Errorf("incomplete replacement sandbox spec for %s", record.SandboxID)
				}
				collection := filepath.Join(h.config.DinDStateRoot(), "collections", id)
				for _, mount := range spec.Mounts {
					source := filepath.Clean(mount.Source)
					// Plain sandboxes may mount unrelated data at the same target.
					if source == collection || strings.HasPrefix(source, collection+"/") ||
						(mount.Destination == dindImagesTarget && !filepath.IsAbs(source)) {
						return false, fmt.Errorf("tracked sandbox has a missing DinD ownership reference")
					}
				}
			}
			if _, err := h.dindOwnerPin(ctx, record.SandboxID, sb.Metadata); err != nil {
				return false, err
			}
		}
	}
	return h.dindLeases().Collect(ctx, id, func() error {
		collection := filepath.Join(h.config.DinDStateRoot(), "collections", id)
		// Include exports left by an interrupted prepare before the final database update.
		// The private collection lock has already drained image preparations. Read
		// mount metadata only: never enumerate or recurse through a ROFS root.
		mounts, err := mountinfo.GetMounts(nil)
		if err != nil {
			return err
		}
		for _, mount := range mounts {
			if strings.HasPrefix(mount.Mountpoint, collection+"/") {
				name := strings.TrimPrefix(mount.Mountpoint, collection+"/")
				if len(name) != 64 {
					return fmt.Errorf("unknown mount in DinD collection")
				}
				if _, err := hex.DecodeString(name); err != nil {
					return fmt.Errorf("unknown mount in DinD collection")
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
			return fmt.Errorf("DinD image service unavailable")
		}
		if err := h.imageMod.ReleaseManagedImages(ctx, id); err != nil {
			return err
		}
		// Unmounts and provider release must all succeed before capability and
		// metadata deletion. A partial failure remains tombstoned for retry.
		if err := os.RemoveAll(collection); err != nil {
			return err
		}
		return os.Remove(filepath.Join(h.config.DinDStateRoot(), "records", id+".json"))
	})
}

// Reconcile live owners before accepting new requests.
func (h *sandboxService) recoverDinDCollections(ctx context.Context) error {
	if h.config.DinDStateRoot() == "" {
		return nil
	}
	known := map[string]bool{}
	liveCollections := map[string]bool{}
	for _, sb := range h.sandboxManager.List() {
		if _, err := h.dindOwnerPin(ctx, filepath.Base(sb.PATH), sb.Metadata); err != nil {
			return err
		}
		if id := sb.Metadata.GetDindCollectionID(); id != "" {
			known[dindOwnerName(sb.Metadata.ID)] = true
			liveCollections[id] = true
		}
	}
	root := h.config.DinDStateRoot()
	owners, err := os.ReadDir(filepath.Join(root, "owners"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, owner := range owners {
		if !owner.IsDir() || !known[owner.Name()] {
			return fmt.Errorf("unmatched DinD sandbox owner; refusing collection cleanup")
		}
	}
	entries, err := os.ReadDir(filepath.Join(h.config.DinDStateRoot(), "records"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !collectionIDPattern.MatchString(id) {
			continue
		}
		collected, err := h.collectDinDCollection(ctx, id)
		if err != nil {
			return err
		}
		if collected {
			continue
		}
		lease, err := h.dindLeases().Lock(ctx, id, false)
		if err != nil {
			return err
		}
		if err := h.recoverDinDCollectionRoot(id, liveCollections[id]); err != nil {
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
				err = h.prepareDinD(ctx, id, chain, h.config.DinD != nil && h.config.DinD.OCIFallbackOnNydusError, liveCollections[id])
			} else {
				err = h.bindDinDImage(ctx, id, chain, image.Backend, liveCollections[id])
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

func (h *sandboxService) recoverDinDCollectionRoot(id string, live bool) error {
	root := filepath.Join(h.config.DinDStateRoot(), "collections", id)
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("DinD collection storage is unavailable")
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
		return fmt.Errorf("live DinD collection has no shared export root; refusing replacement")
	}
	if !mounted {
		if err := unix.Mount(root, root, "", unix.MS_BIND, ""); err != nil {
			return err
		}
	}
	return unix.Mount("", root, "", unix.MS_SHARED, "")
}

func (h *sandboxService) exportPath(id, chain string) string {
	return filepath.Join(h.config.DinDStateRoot(), "collections", id, strings.TrimPrefix(chain, "sha256:"))
}

func (h *sandboxService) bindDinDImage(ctx context.Context, id, chain, backend string, live bool) error {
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
		return fmt.Errorf("recovered DinD ROFS is not mounted")
	}
	if to != nil && from.Major == to.Major && from.Minor == to.Minor && from.Root == to.Root {
		if strings.Contains(","+to.Options+",", ",ro,") {
			return nil
		}
		// The process may have stopped between bind and read-only remount.
		return unix.Mount("", destination, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, "")
	}
	if live {
		return fmt.Errorf("live DinD collection has a stale export; refusing replacement")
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
	h.cleanupCancel = make(chan struct{})
	h.cleanupWait.Add(1)
	go func() {
		defer h.cleanupWait.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-h.cleanupCancel:
				return
			case <-ticker.C:
				h.reapFailedXPUStarts()
				if h.config.DinDStateRoot() == "" {
					continue
				}
				entries, err := os.ReadDir(filepath.Join(h.config.DinDStateRoot(), "records"))
				if err != nil {
					continue
				}
				for _, entry := range entries {
					select {
					case <-h.cleanupCancel:
						return
					default:
					}
					id := strings.TrimSuffix(entry.Name(), ".json")
					if !collectionIDPattern.MatchString(id) {
						continue
					}
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					_, err := h.collectDinDCollection(ctx, id)
					cancel()
					if err != nil {
						logrus.WithError(err).WithField("collection_id", id).Warn("DinD image collection cleanup deferred")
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
		case <-h.cleanupCancel:
			return
		default:
		}
		if err := h.deleteSandboxAttempt(context.Background(), attempt.Metadata.ID, attempt); err != nil {
			logrus.WithError(err).WithField("sandbox_id", attempt.Metadata.ID).Warn("XPU start cleanup deferred")
		}
	}
}
