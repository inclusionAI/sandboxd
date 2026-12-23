package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/registryauth"
	"golang.org/x/sys/unix"
)

const managedProfileKey = "managedRuntimeProfile"
const managedCollectionLabel = "akernel.managed_runtime.collection"
const managedOwnerLabel = "akernel.managed_runtime.owner"
const managedProfileLabel = "akernel.managed_runtime.profile"
const extraImagesFile = "extra_images.json"

var managedName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var managedID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// These are the normalized fallbacks when the standard login key is absent.
var dockerHubAuthorities = []string{name.DefaultRegistry, "docker.io", "registry-1.docker.io"}

type managedRecord struct {
	LifecycleVersion int    `json:"lifecycle_version,omitempty"`
	CollectionID     string `json:"collection_id"`
	TenantID         string `json:"tenant_id"`
	Profile          string `json:"profile"`
	ProfileDigest    string `json:"profile_digest"`
	Registry         string `json:"registry"`
	RepositoryPrefix string `json:"repository_prefix"`
	Scheme           string `json:"scheme"`
	TokenSHA256      string `json:"token_sha256"`
}

type extraImages struct {
	Version       int                      `json:"version"`
	Images        map[string]api.DinDMount `json:"images"`
	TenantID      string                   `json:"tenant_id"`
	Profile       string                   `json:"profile"`
	ProfileDigest string                   `json:"profile_digest"`
}

// This internal collection key cannot be selected via managedRuntimeProfile.
const dindCollection = "@dind"
const dindToolsTarget = "/__dind"

func (r managedRecord) guestDir(root string) string {
	if r.Profile == dindCollection {
		return filepath.Join(root, "collections", r.CollectionID, ".metadata")
	}
	return filepath.Join(root, "guests", r.CollectionID)
}

// Reuse the collection, lease and registry policy machinery without
// requiring a managed tool image or publishing a selectable profile.
func configureDinD(cfg *config.Config) {
	if cfg.ManagedRuntimeRoot == "" {
		cfg.ManagedRuntimeRoot = filepath.Join(cfg.RootDir, "dind")
	}
	d := cfg.DinD
	if d == nil {
		return
	}
	if cfg.ManagedRuntimeProfiles == nil {
		cfg.ManagedRuntimeProfiles = make(map[string]config.ManagedRuntimeProfile)
	}
	cfg.ManagedRuntimeProfiles[dindCollection] = config.ManagedRuntimeProfile{
		DinD: true, ToolsDir: d.ToolsDir, AllowedTenants: d.AllowedTenants, Registry: d.Registry,
		RegistryInsecure: d.RegistryInsecure, PullTimeout: d.PullTimeout,
		OCIFallbackOnNydusError: d.OCIFallbackOnNydusError,
	}
}

func managedProfileSelection(extra map[string]json.RawMessage) (string, error) {
	selected, ok := extra[managedProfileKey]
	switch string(extra["dind"]) {
	case "true":
		if ok {
			return "", fmt.Errorf("dind conflicts with managedRuntimeProfile")
		}
		return dindCollection, nil
	case "", "false":
	default:
		return "", fmt.Errorf("dind must be a boolean")
	}
	if _, present := extra["dockerStorageMB"]; present {
		return "", fmt.Errorf("dockerStorageMB requires dind=true: %w", errord.ErrInvalidArgument)
	}
	if !ok {
		return "", nil
	}
	var profile string
	if err := json.Unmarshal(selected, &profile); err != nil || !managedName.MatchString(profile) {
		return "", fmt.Errorf("invalid managed runtime profile")
	}
	return profile, nil
}

func profileFingerprint(profile config.ManagedRuntimeProfile) string {
	// Access policy and request deadlines do not change the saved runtime layout.
	profile.PullTimeout = 0
	profile.OCIFallbackOnNydusError = false
	profile.AllowedTenants = nil
	profile.SourceRegistryAuthFiles = nil
	profile.RegistryAuthFile = ""
	data, _ := json.Marshal(profile)
	value := sha256.Sum256(data)
	return hex.EncodeToString(value[:])
}

func managedDockerConfigKey(host string) string {
	if slices.Contains(dockerHubAuthorities, host) {
		return authn.DefaultAuthKey
	}
	return host
}

func managedRegistryAuth(path, host string) (string, error) {
	exactKey := managedDockerConfigKey(host)
	fallbackKeys := []string{host}
	if exactKey == authn.DefaultAuthKey {
		fallbackKeys = dockerHubAuthorities
	}
	entry, err := registryauth.LoadEntry(path, exactKey, fallbackKeys...)
	auth := entry.Auth
	if err != nil || auth == "" {
		return "", errors.New("managed Registry credential is unavailable")
	}
	decoded, err := base64.StdEncoding.DecodeString(auth)
	username, _, ok := strings.Cut(string(decoded), ":")
	if err != nil || !ok || username == "" {
		// The Docker CLI would reject the entire config. Keep the error secret-free.
		return "", errors.New("managed Registry credential must be base64-encoded username:password")
	}
	return auth, nil
}

func managedDockerAuths(profile config.ManagedRuntimeProfile) (map[string]map[string]string, error) {
	auths := map[string]map[string]string{}
	if profile.DinD {
		return auths, nil
	}
	publishAuth, err := managedRegistryAuth(profile.RegistryAuthFile, profile.Registry)
	if err != nil {
		return nil, err
	}
	auths[managedDockerConfigKey(profile.Registry)] = map[string]string{"auth": publishAuth}
	for host, path := range profile.SourceRegistryAuthFiles {
		if _, err := name.NewRegistry(host, name.StrictValidation); err != nil || !filepath.IsAbs(path) {
			return nil, errors.New("invalid managed source Registry configuration")
		}
		key := managedDockerConfigKey(host)
		if _, exists := auths[key]; exists {
			return nil, fmt.Errorf("managed source Registry %q is already configured", host)
		}
		auth, err := managedRegistryAuth(path, host)
		if err != nil {
			return nil, fmt.Errorf("managed source Registry %q: %w", host, err)
		}
		auths[key] = map[string]string{"auth": auth}
	}
	return auths, nil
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
	return errors.Join(writeErr, syncErr, file.Close())
}

func applyManagedTool(request *runtime.StartRequest, profileName string, profile config.ManagedRuntimeProfile) error {
	minimumMB, err := profile.MinimumStorageMB()
	if err != nil {
		return err
	}
	if request.WritableLayerLimitBytes < minimumMB<<20 {
		return fmt.Errorf("managed runtime profile %q requires at least %d MiB total writable storage (upper plus root)", profileName, minimumMB)
	}
	if _, err := name.NewDigest(profile.Image); err != nil {
		return fmt.Errorf("managed runtime requires a pinned tool image: %w", err)
	}
	if !filepath.IsAbs(profile.BootstrapRoot) {
		return fmt.Errorf("managed runtime requires an operator-owned bootstrap root")
	}
	buildIncomplete := !profile.DinD && (profile.ProviderURL == "" || profile.BuildkitEndpoint == "")
	if profile.WritableMB < 1 || buildIncomplete || profile.Registry == "" {
		return fmt.Errorf("managed runtime operator profile is incomplete")
	}
	hasBootstrap := false
	for _, mount := range request.Mounts {
		if mount.Target == "/__adx" && mount.Type == "erofs" && mount.GetHostPath() == profile.BootstrapRoot && slices.Contains(mount.Options, "ro") {
			hasBootstrap = true
			continue
		}
		if mount.GetHostPath() != "" {
			return fmt.Errorf("managed runtime does not accept client-selected node paths")
		}
		for _, target := range []string{"/__adx", "/opt/akernel-images", "/run/akernel-build", "/root/.docker/config.json", "/var/lib/akernel-image-snapshots"} {
			requested := filepath.Clean(mount.Target)
			if requested == "/" || requested == target || strings.HasPrefix(target, requested+"/") || strings.HasPrefix(requested, target+"/") {
				return fmt.Errorf("managed runtime mount target is platform-owned: %s", target)
			}
		}
	}
	var extra map[string]any
	if err := json.Unmarshal([]byte(request.ExtraConfig), &extra); err != nil {
		return err
	}
	if _, ok := extra["fileBackedTmpfsMounts"]; ok {
		return fmt.Errorf("managed runtime writable backing is platform-owned")
	}
	request.Rootfs = &runtime.RootfsConfig{Readonly: false, Type: runtime.RootfsSrcType_IMAGE, Source: &runtime.RootfsConfig_ImageUrl{ImageUrl: profile.Image}}
	if !hasBootstrap {
		request.Mounts = append(request.Mounts, &runtime.Mount{Type: "erofs", Target: "/__adx", Options: []string{"ro"}, Source: &runtime.Mount_HostPath{HostPath: profile.BootstrapRoot}})
	}
	extra["fileBackedTmpfsMounts"] = []map[string]any{{"target": "/var/lib/akernel-image-snapshots", "sizeMB": profile.WritableMB}}
	data, err := json.Marshal(extra)
	if err != nil {
		return err
	}
	request.ExtraConfig = string(data)
	return nil
}

// applyDinDStorage translates the standalone Docker quota to the same
// anonymous filestore layout used by managed tools. The caller supplies
// the combined hard limit. Runsc's mount preparation deducts each mount once.
func applyDinDStorage(request *runtime.StartRequest, extra map[string]json.RawMessage, profile *config.ManagedRuntimeProfile) error {
	if err := json.Unmarshal(extra["dockerStorageMB"], &profile.WritableMB); err != nil || profile.WritableMB <= 0 {
		return fmt.Errorf("dind requires dockerStorageMB to be a positive integer in MiB: %w", errord.ErrInvalidArgument)
	}
	limit := max(request.WritableLayerLimitBytes, request.GetRootfs().GetWritableLayerSizeBytes())
	if limit == 0 || uint64(profile.WritableMB) > (limit-1)>>20 {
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
	mount := json.RawMessage(fmt.Sprintf(`{"target":"/var/lib/akernel-image-snapshots","sizeMB":%d}`, profile.WritableMB))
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

// DinD and managed tools share collection ownership. Only managed tools
// replace the rootfs.
func (h *sandboxService) configureManagedRuntime(request *runtime.StartRequest, checkpointDir string) (*managedRecord, error) {
	var extra map[string]json.RawMessage
	if request.ExtraConfig != "" {
		if err := json.Unmarshal([]byte(request.ExtraConfig), &extra); err != nil {
			return nil, err
		}
	}
	profileName, err := managedProfileSelection(extra)
	if err != nil {
		return nil, err
	}
	if request.Labels[managedCollectionLabel] != "" || request.Labels[managedProfileLabel] != "" || request.Labels[managedOwnerLabel] != "" {
		return nil, fmt.Errorf("managed runtime labels are platform-owned")
	}
	if checkpointDir != "" {
		if _, err := os.Stat(filepath.Join(checkpointDir, "managed-runtime.json")); !os.IsNotExist(err) {
			return nil, fmt.Errorf("legacy managed checkpoint requires the original sandboxd version and node state")
		}
	}
	if profileName == "" {
		if checkpointDir != "" {
			if _, err := os.Stat(filepath.Join(checkpointDir, extraImagesFile)); !os.IsNotExist(err) {
				return nil, fmt.Errorf("managed runtime profile is required for this checkpoint")
			}
		}
		return nil, nil
	}
	profile, ok := h.config.ManagedRuntimeProfiles[profileName]
	if !ok {
		if profileName == dindCollection {
			return nil, fmt.Errorf("DinD image access is disabled on this node")
		}
		return nil, fmt.Errorf("managed runtime profile is unavailable")
	}
	tenant := request.Labels["adx.tenant_id"]
	if tenant == "" || !slices.Contains(profile.AllowedTenants, tenant) {
		return nil, fmt.Errorf("managed runtime profile is not authorized for this tenant: %w", errord.ErrPermissionDenied)
	}
	if request.Runtime != config.RuntimeNameRunsc {
		return nil, fmt.Errorf("managed Docker runtime requires runsc")
	}
	root := h.config.ManagedRuntimeRoot
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return nil, fmt.Errorf("invalid image collection root")
	}
	standalone := profileName == dindCollection
	if standalone {
		// The per-request profile fingerprint binds the quota to the checkpoint.
		if err := applyDinDStorage(request, extra, &profile); err != nil {
			return nil, err
		}
		if profile.ToolsDir != "" {
			// Only the per-request copy carries the verified bundle identity.
			profile.ToolsDigest, err = verifyDinDTools(profile.ToolsDir, root)
			if err != nil {
				return nil, err
			}
		}
		for _, m := range request.Mounts {
			target := filepath.Clean(m.GetTarget())
			if profile.ToolsDir != "" && (mountDestinationsOwn([]string{target}, dindToolsTarget) || strings.HasPrefix(target, dindToolsTarget+"/")) {
				return nil, fmt.Errorf("mount conflicts with DinD tools directory")
			}
			if mountDestinationsOwn([]string{target}, "/opt/akernel-images") || strings.HasPrefix(target, "/opt/akernel-images/") {
				return nil, fmt.Errorf("mount conflicts with DinD image directory")
			}
		}
	} else if err := applyManagedTool(request, profileName, profile); err != nil {
		return nil, err
	}
	var identity [16]byte
	if _, err := rand.Read(identity[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(identity[:])
	prefix := profile.RepositoryPrefix
	if prefix == "" {
		prefix = "managed"
	}
	if matched, _ := regexp.MatchString(`^[a-z0-9][a-z0-9/_-]*$`, prefix); !matched {
		return nil, fmt.Errorf("invalid managed artifact repository prefix")
	}
	scheme := "https"
	if profile.RegistryInsecure {
		scheme = "http"
	}
	record := managedRecord{LifecycleVersion: managedLifecycleVersion, CollectionID: id, TenantID: tenant, Profile: profileName, ProfileDigest: profileFingerprint(profile), Registry: profile.Registry, RepositoryPrefix: prefix + "/" + id + "/", Scheme: scheme}
	collection := filepath.Join(root, "collections", id)
	bindReadOnly := func(source, target string) {
		request.Mounts = append(request.Mounts, &runtime.Mount{
			Type: "bind", Target: target, Options: []string{"ro", "rbind"},
			Source: &runtime.Mount_HostPath{HostPath: source},
		})
	}
	bindReadOnly(collection, "/opt/akernel-images")
	if standalone && profile.ToolsDir != "" {
		bindReadOnly(profile.ToolsDir, dindToolsTarget)
	}
	if !standalone {
		guest := record.guestDir(root)
		bindReadOnly(guest, "/run/akernel-build")
		bindReadOnly(filepath.Join(guest, "docker-config.json"), "/root/.docker/config.json")
	}
	request.Labels[managedProfileLabel] = profileName
	request.Labels[managedCollectionLabel] = id
	return &record, nil
}

// Create the collection and pull images only after Start has admitted the
// restore, reserved its ID and validated the target directory.
func (h *sandboxService) prepareManagedRuntime(ctx context.Context, record *managedRecord, checkpointDir string) (func(), error) {
	if record == nil {
		return nil, nil
	}
	root := h.config.ManagedRuntimeRoot
	id := record.CollectionID
	profile := h.config.ManagedRuntimeProfiles[record.Profile]
	standalone := record.Profile == dindCollection
	guest := record.guestDir(root)
	collection := filepath.Join(root, "collections", id)
	var saved extraImages
	if checkpointDir != "" {
		data, err := os.ReadFile(filepath.Join(checkpointDir, extraImagesFile))
		if err != nil {
			return nil, fmt.Errorf("read extra image metadata: %w", err)
		}
		if err := json.Unmarshal(data, &saved); err != nil {
			return nil, err
		}
		if saved.Version != 1 || saved.Images == nil || saved.TenantID != record.TenantID || saved.Profile != record.Profile || saved.ProfileDigest != record.ProfileDigest {
			return nil, fmt.Errorf("invalid extra image metadata or unauthorized profile")
		}
	}
	var finish func()
	auths, err := managedDockerAuths(profile)
	if err != nil {
		return nil, err
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, err
	}
	token := id + "." + hex.EncodeToString(secret[:])
	hash := sha256.Sum256([]byte(token))
	record.TokenSHA256 = hex.EncodeToString(hash[:])
	for _, part := range []string{"records", "guests", "collections"} {
		if err := os.MkdirAll(filepath.Join(root, part), 0700); err != nil {
			return nil, err
		}
	}
	if err := os.Mkdir(collection, 0755); err != nil {
		return nil, err
	}
	discard := func() {
		_ = os.Remove(filepath.Join(root, "records", id+".json"))
		if finish != nil {
			finish()
		}
		_ = unix.Unmount(collection, 0)
		_ = os.RemoveAll(guest)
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
	if !standalone {
		endpoint = h.dindAddress()
	}
	hosts := fmt.Sprintf("server = \"http://%s\"\ncapabilities = [\"pull\", \"resolve\"]\n[header]\nX-Akernel-Token = \"%s\"\n", endpoint, token)
	if err := os.WriteFile(filepath.Join(guest, "hosts.toml"), []byte(hosts), 0400); err != nil {
		discard()
		return nil, err
	}
	if !standalone {
		profileData := map[string]any{"writable_mb": profile.WritableMB}
		if !profile.DinD {
			profileData = map[string]any{"registry": profile.Registry, "registry_insecure": profile.RegistryInsecure, "prefix": strings.TrimSuffix(record.RepositoryPrefix, "/"), "endpoint": profile.BuildkitEndpoint, "builder": "akernel-remote", "provider": profile.ProviderURL, "token_file": "/run/akernel-build/token", "writable_mb": profile.WritableMB}
		}
		profileData["dind"] = "http://" + endpoint
		if err := writePrivateJSON(filepath.Join(guest, "profile.json"), profileData, 0400); err != nil {
			discard()
			return nil, err
		}
		if err := writePrivateJSON(filepath.Join(guest, "docker-config.json"), map[string]any{"auths": auths}, 0400); err != nil {
			discard()
			return nil, err
		}
	}
	if err := h.managedLeases().Create(id); err != nil {
		discard()
		return nil, err
	}
	// Publish only after pinning. Before publication GC cannot see the
	// collection, so a failed start must also remove its anchor.
	finish, err = h.pinManagedOperation(ctx, id)
	if err == nil {
		err = writePrivateJSON(filepath.Join(root, "records", id+".json"), record, 0600)
	}
	if err != nil {
		discard()
		return nil, errors.Join(err, os.Remove(filepath.Join(root, "leases", id)))
	}
	rollback := func() {
		finish()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = h.collectManagedCollection(ctx, id)
	}
	for chain, image := range saved.Images {
		if err := h.imageMod.RestoreDinD(id, chain, image); err != nil {
			rollback()
			return nil, err
		}
		if image.Backend == "" {
			continue
		}
		pullCtx, cancel := context.WithTimeout(ctx, profile.PullTimeout)
		err := h.prepareDinD(pullCtx, id, chain, profile, false)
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
	lease, err := h.managedLeases().Lock(ctx, id, false)
	if err != nil {
		return nil, err
	}
	record, err := h.managedRecordForCollection(id)
	if err != nil {
		lease.Close()
		return nil, err
	}
	images, err := h.collectionImages(id, true)
	if err != nil {
		lease.Close()
		return nil, err
	}
	saved := extraImages{Version: 1, Images: images, TenantID: record.TenantID, Profile: record.Profile, ProfileDigest: record.ProfileDigest}
	if err := writePrivateJSON(filepath.Join(directory, extraImagesFile), saved, 0600); err != nil {
		lease.Close()
		return nil, err
	}
	return func() { lease.Close() }, nil
}
