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
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/xpumanager"
	"golang.org/x/sys/unix"
)

const dindToolsTarget = "/__dind"
const dindImagesTarget = "/opt/akernel-images"
const extraImagesFile = "extra_images.json"
const extraImagesVersion = 2

var collectionIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

// Docker Hub is never eligible for private registry conversion.
var dockerHubAuthorities = []string{name.DefaultRegistry, "docker.io", "registry-1.docker.io"}

type dindRecord struct {
	LifecycleVersion int    `json:"lifecycle_version,omitempty"`
	CollectionID     string `json:"collection_id"`
	TenantID         string `json:"tenant_id"`
	LayoutDigest     string `json:"layout_digest"`
	SandboxID        string `json:"sandbox_id"`
	TokenSHA256      string `json:"token_sha256"`
}

type extraImages struct {
	Version      int                      `json:"version"`
	Images       map[string]api.DinDMount `json:"images"`
	TenantID     string                   `json:"tenant_id"`
	LayoutDigest string                   `json:"layout_digest,omitempty"`
}

type dindLayout struct {
	ToolsDir         string `json:"toolsDir,omitempty"`
	ToolsDigest      string `json:"toolsDigest,omitempty"`
	Registry         string `json:"registry"`
	RegistryInsecure bool   `json:"registryInsecure"`
	DockerStorageMB  int    `json:"dockerStorageMB"`
}

func layoutDigest(value dindLayout) string {
	data, _ := json.Marshal(value)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writePrivateJSON(path string, value any, mode os.FileMode) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	if err := errors.Join(writeErr, syncErr, file.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

func applyDinDStorage(request *runtime.StartRequest, extra map[string]json.RawMessage, layout *dindLayout) error {
	if err := json.Unmarshal(extra["dockerStorageMB"], &layout.DockerStorageMB); err != nil || layout.DockerStorageMB <= 0 {
		return fmt.Errorf("dind requires dockerStorageMB to be a positive integer in MiB: %w", errord.ErrInvalidArgument)
	}
	limit := max(request.WritableLayerLimitBytes, request.GetRootfs().GetWritableLayerSizeBytes())
	if limit == 0 || uint64(layout.DockerStorageMB) > (limit-1)>>20 {
		return fmt.Errorf("dockerStorageMB must leave writable storage for the root filesystem: %w", errord.ErrInvalidArgument)
	}

	var mounts []json.RawMessage
	for key, raw := range extra {
		if !strings.EqualFold(key, "fileBackedTmpfsMounts") {
			continue
		}
		if key != "fileBackedTmpfsMounts" || json.Unmarshal(raw, &mounts) != nil {
			return fmt.Errorf("invalid fileBackedTmpfsMounts: %w", errord.ErrInvalidArgument)
		}
	}
	mount := json.RawMessage(fmt.Sprintf(`{"target":"/var/lib/akernel-image-snapshots","sizeMB":%d}`, layout.DockerStorageMB))
	data, err := json.Marshal(append(mounts, mount))
	if err != nil {
		return err
	}
	extra["fileBackedTmpfsMounts"] = data
	data, err = json.Marshal(extra)
	if err != nil {
		return err
	}
	request.ExtraConfig = string(data)
	return nil
}

func (h *sandboxService) configureDinDRequest(request *runtime.StartRequest, checkpointDir string) (*dindRecord, error) {
	var extra map[string]json.RawMessage
	if request.ExtraConfig != "" {
		if err := json.Unmarshal([]byte(request.ExtraConfig), &extra); err != nil {
			return nil, err
		}
	}
	if _, removed := extra["managedRuntimeProfile"]; removed {
		return nil, fmt.Errorf("managedRuntimeProfile was removed; use dind and dockerStorageMB: %w", errord.ErrInvalidArgument)
	}
	switch string(extra["dind"]) {
	case "true", "false", "":
	default:
		return nil, fmt.Errorf("dind must be a boolean: %w", errord.ErrInvalidArgument)
	}
	if checkpointDir != "" {
		if _, err := os.Stat(filepath.Join(checkpointDir, "managed-runtime.json")); !os.IsNotExist(err) {
			return nil, fmt.Errorf("legacy managed checkpoint requires the original sandboxd version and node state")
		}
	}
	if string(extra["dind"]) != "true" {
		if _, ok := extra["dockerStorageMB"]; ok {
			return nil, fmt.Errorf("dockerStorageMB requires dind=true: %w", errord.ErrInvalidArgument)
		}
		if checkpointDir != "" {
			if _, err := os.Stat(filepath.Join(checkpointDir, extraImagesFile)); !os.IsNotExist(err) {
				return nil, fmt.Errorf("dind is required for this checkpoint")
			}
		}
		return nil, nil
	}
	// GPU starts can publish pending metadata before the OCI spec exists.
	// DinD recovery needs that spec to identify the pool leases.
	for _, allocation := range request.XpuAllocations {
		if strings.ToLower(strings.TrimSpace(allocation.GetType())) == xpumanager.TypeGPU {
			return nil, fmt.Errorf("dind=true cannot be combined with GPU allocations in xpu_allocations: %w", errord.ErrInvalidArgument)
		}
	}
	policy := h.config.DinD
	if policy == nil {
		return nil, fmt.Errorf("DinD image access is disabled on this node")
	}
	tenant := request.Labels["adx.tenant_id"]
	if tenant == "" || !slices.Contains(policy.AllowedTenants, tenant) {
		return nil, fmt.Errorf("DinD is not authorized for this tenant: %w", errord.ErrPermissionDenied)
	}
	if request.Runtime != config.RuntimeNameRunsc {
		return nil, fmt.Errorf("DinD requires runsc")
	}
	root := h.config.DinDStateRoot()
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return nil, fmt.Errorf("invalid image collection root")
	}
	layout := dindLayout{ToolsDir: policy.ToolsDir, Registry: policy.Registry, RegistryInsecure: policy.RegistryInsecure}
	if err := applyDinDStorage(request, extra, &layout); err != nil {
		return nil, err
	}
	if policy.ToolsDir != "" {
		// Bind the verified bundle identity to this request.
		digest, err := verifyDinDTools(policy.ToolsDir, root)
		if err != nil {
			return nil, err
		}
		layout.ToolsDigest = digest
	}
	for _, m := range request.Mounts {
		target := filepath.Clean(m.GetTarget())
		if policy.ToolsDir != "" && (mountDestinationsOwn([]string{target}, dindToolsTarget) || strings.HasPrefix(target, dindToolsTarget+"/")) {
			return nil, fmt.Errorf("mount conflicts with DinD tools directory")
		}
		if mountDestinationsOwn([]string{target}, dindImagesTarget) || strings.HasPrefix(target, dindImagesTarget+"/") {
			return nil, fmt.Errorf("mount conflicts with DinD image directory")
		}
	}
	var identity [16]byte
	if _, err := rand.Read(identity[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(identity[:])
	record := dindRecord{LifecycleVersion: dindLifecycleVersion, CollectionID: id, TenantID: tenant, LayoutDigest: layoutDigest(layout)}
	collection := filepath.Join(root, "collections", id)
	bindReadOnly := func(source, target string) {
		request.Mounts = append(request.Mounts, &runtime.Mount{
			Type: "bind", Target: target, Options: []string{"ro", "rbind"},
			Source: &runtime.Mount_HostPath{HostPath: source},
		})
	}
	bindReadOnly(collection, dindImagesTarget)
	if policy.ToolsDir != "" {
		bindReadOnly(policy.ToolsDir, dindToolsTarget)
	}
	return &record, nil
}

// Stage outside records so a crash during the write cannot expose partial JSON.
// Publish without replacement before Pending becomes durable. GC can see the
// record immediately, but must take the same lease lock and recheck its links.
func (h *sandboxService) publishDinDStart(ctx context.Context, record *dindRecord) (finish func(), published bool, err error) {
	root := h.config.DinDStateRoot()
	id := record.CollectionID
	staged := filepath.Join(root, "leases", id+".json")
	if err := writePrivateJSON(staged, record, 0600); err != nil {
		return nil, false, err
	}
	defer os.Remove(staged)
	records := filepath.Join(root, "records")
	finish, err = h.pinDinDOperation(ctx, id, func() error {
		if err := os.Link(staged, filepath.Join(records, id+".json")); err != nil {
			return err
		}
		published = true
		dir, err := os.Open(records)
		if err != nil {
			return err
		}
		return errors.Join(dir.Sync(), dir.Close())
	})
	return finish, published, err
}

// Create the collection and pull images only after Start has admitted the
// restore, reserved its ID and validated the target directory.
func (h *sandboxService) prepareDinDCollection(ctx context.Context, record *dindRecord, checkpointDir string) (func(), error) {
	if record == nil {
		return nil, nil
	}
	root := h.config.DinDStateRoot()
	id := record.CollectionID
	policy := h.config.DinD
	collection := filepath.Join(root, "collections", id)
	guest := filepath.Join(collection, ".metadata")
	var saved extraImages
	if checkpointDir != "" {
		data, err := os.ReadFile(filepath.Join(checkpointDir, extraImagesFile))
		if err != nil {
			return nil, fmt.Errorf("read extra image metadata: %w", err)
		}
		if err := json.Unmarshal(data, &saved); err != nil {
			return nil, err
		}
		if saved.Version != extraImagesVersion {
			return nil, fmt.Errorf("unsupported extra image metadata version %d (require %d)", saved.Version, extraImagesVersion)
		}
		if saved.Images == nil || saved.TenantID != record.TenantID || saved.LayoutDigest == "" || saved.LayoutDigest != record.LayoutDigest {
			return nil, fmt.Errorf("invalid extra image metadata or incompatible DinD layout")
		}
	}
	if !config.IsValidSandboxID(record.SandboxID) {
		return nil, fmt.Errorf("missing reserved DinD sandbox ID")
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, err
	}
	token := id + "." + hex.EncodeToString(secret[:])
	hash := sha256.Sum256([]byte(token))
	record.TokenSHA256 = hex.EncodeToString(hash[:])
	for _, part := range []string{"records", "collections"} {
		if err := os.MkdirAll(filepath.Join(root, part), 0700); err != nil {
			return nil, err
		}
	}
	if err := os.Mkdir(collection, 0755); err != nil {
		return nil, err
	}
	discard := func() {
		_ = unix.Unmount(collection, 0)
		_ = os.RemoveAll(collection)
	}
	if err := unix.Mount(collection, collection, "", unix.MS_BIND, ""); err != nil {
		discard()
		return nil, err
	}
	if err := unix.Mount("", collection, "", unix.MS_SHARED, ""); err != nil {
		discard()
		return nil, err
	}
	if err := os.Mkdir(guest, 0700); err != nil {
		discard()
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(guest, "token"), []byte(token), 0400); err != nil {
		discard()
		return nil, err
	}
	// Docker reopens this file for each pull, including after restore.
	endpoint := "sandboxd.akernel.internal:15272"
	hosts := fmt.Sprintf("server = \"http://%s\"\ncapabilities = [\"pull\", \"resolve\"]\n[header]\nX-Akernel-Token = \"%s\"\n", endpoint, token)
	if err := os.WriteFile(filepath.Join(guest, "hosts.toml"), []byte(hosts), 0400); err != nil {
		discard()
		return nil, err
	}
	if err := h.dindLeases().Create(id); err != nil {
		discard()
		return nil, err
	}
	finish, published, err := h.publishDinDStart(ctx, record)
	if err != nil && !published {
		discard()
		return nil, errors.Join(err, os.Remove(filepath.Join(root, "leases", id)))
	}
	// Once visible, even a failed pin must go through fenced collection.
	rollback := func() {
		if finish != nil {
			finish()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = h.collectDinDCollection(ctx, id)
	}
	if err != nil {
		rollback()
		return nil, err
	}
	for chain, image := range saved.Images {
		if err := h.imageMod.RestoreDinD(id, chain, image); err != nil {
			rollback()
			return nil, err
		}
		if image.Backend == "" {
			continue
		}
		pullCtx, cancel := context.WithTimeout(ctx, policy.PullTimeout)
		err := h.prepareDinD(pullCtx, id, chain, policy.OCIFallbackOnNydusError, false)
		cancel()
		if err != nil {
			rollback()
			return nil, fmt.Errorf("restore %s: %w", chain, err)
		}
	}
	return rollback, nil
}

// Hold the collection lock from the metadata read through runtime capture.
// Concurrent prepares take its shared lock and cannot publish a new lower
// between these two steps. The checkpoint itself owns no node resources.
func (h *sandboxService) checkpointExtraImages(ctx context.Context, id, directory string) (func(), error) {
	if id == "" {
		return func() {}, nil
	}
	lease, err := h.dindLeases().Lock(ctx, id, false)
	if err != nil {
		return nil, err
	}
	record, err := h.dindRecordForCollection(id)
	if err != nil {
		lease.Close()
		return nil, err
	}
	images, err := h.collectionImages(id, true)
	if err != nil {
		lease.Close()
		return nil, err
	}
	saved := extraImages{Version: extraImagesVersion, Images: images, TenantID: record.TenantID, LayoutDigest: record.LayoutDigest}
	if err := writePrivateJSON(filepath.Join(directory, extraImagesFile), saved, 0600); err != nil {
		lease.Close()
		return nil, err
	}
	return func() { lease.Close() }, nil
}
