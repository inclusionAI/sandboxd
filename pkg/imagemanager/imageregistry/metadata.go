package imageregistry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	registrytransport "github.com/google/go-containerregistry/pkg/v1/remote/transport"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
)

const MaxMetadataBytes = 16 << 20

// Metadata returns bounded, digest-verified OCI JSON through the same node
// credential/keychain and standard Registry challenge protocol as image pulls.
// Runtime adapters never receive passwords or implement Bearer token exchange.
func (c *Client) Metadata(ctx context.Context, reference, kind string, insecure bool) ([]byte, string, error) {
	if kind != "manifests" && kind != "blobs" {
		return nil, "", fmt.Errorf("invalid Registry metadata kind")
	}
	return c.metadata(ctx, reference, kind, insecure, "")
}

func (c *Client) metadata(ctx context.Context, reference, kind string, insecure bool, proxy string) ([]byte, string, error) {
	if c == nil {
		return nil, "", fmt.Errorf("Registry metadata client is unavailable")
	}
	opts := []name.Option{}
	policyScheme, configured := c.RegistryScheme(reference)
	if configured {
		insecure = policyScheme == "http"
	}
	if insecure {
		opts = append(opts, name.Insecure)
	}
	ref, err := name.NewDigest(reference, opts...)
	if err != nil || !strings.HasPrefix(ref.DigestStr(), "sha256:") {
		return nil, "", fmt.Errorf("immutable sha256 metadata reference required")
	}
	repo := ref.Context()
	scheme := repo.Scheme()
	if configured {
		scheme = policyScheme
	}
	key := proxy + "|" + scheme + "://" + repo.Name()
	c.metadataMu.Lock()
	transport := c.metadataAuth[key]
	c.metadataMu.Unlock()
	if transport == nil {
		auth, err := c.keychain.Resolve(repo)
		if err != nil {
			return nil, "", fmt.Errorf("resolve Registry metadata credentials: %w", err)
		}
		// Network I/O must not hold the cache lock. A concurrent first miss may
		// authenticate twice; later requests reuse the standard refreshable token.
		created, err := registrytransport.NewWithContext(ctx, repo.Registry, auth, c.getOrCreateTransport(proxy), []string{repo.Scope(registrytransport.PullScope)})
		if err != nil {
			return nil, "", fmt.Errorf("authenticate Registry metadata: %w", err)
		}
		c.metadataMu.Lock()
		if c.metadataAuth == nil {
			c.metadataAuth = make(map[string]http.RoundTripper)
		}
		transport = c.metadataAuth[key]
		if transport == nil {
			// Eviction only drops a cache reference. In-flight users retain their
			// transport; all entries share the existing bounded connection pool.
			if len(c.metadataAuth) >= 1024 {
				for old := range c.metadataAuth {
					delete(c.metadataAuth, old)
					break
				}
			}
			c.metadataAuth[key] = created
			transport = created
		}
		c.metadataMu.Unlock()
	}
	url := scheme + "://" + repo.RegistryStr() + "/v2/" + repo.RepositoryStr() + "/" + kind + "/" + ref.DigestStr()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	if kind == "referrers" {
		request.Header.Set("Accept", v1.MediaTypeImageIndex)
	} else {
		request.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/octet-stream")
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return nil, "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("Registry metadata returned HTTP %d", response.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, MaxMetadataBytes+1))
	if err != nil {
		return nil, "", err
	}
	if kind == "referrers" {
		// The URL digest belongs to the subject, not to this mutable index.
		// A partial listing cannot prove absence or uniqueness.
		if len(payload) > MaxMetadataBytes || len(response.Header.Values("Link")) > 0 || response.Header.Get("OCI-Filters-Applied") != "" {
			return nil, "", fmt.Errorf("oversized or paginated referrers index")
		}
	} else if len(payload) > MaxMetadataBytes || fmt.Sprintf("sha256:%x", sha256.Sum256(payload)) != ref.DigestStr() {
		return nil, "", fmt.Errorf("Registry metadata size or digest mismatch")
	}
	return payload, strings.Split(response.Header.Get("Content-Type"), ";")[0], nil
}

// Referrers requires a native, complete OCI 1.1 response. A missing
// fallback tag or an unsupported endpoint is not evidence of a miss.
func (c *Client) Referrers(ctx context.Context, source name.Digest) ([]v1.Descriptor, error) {
	data, media, err := c.metadata(ctx, source.Name(), "referrers", false, "")
	if err != nil {
		return nil, err
	}
	// Some registries encode an empty descriptor list as null. Distinguish
	// that explicit answer from a missing manifests property.
	var index struct {
		SchemaVersion int             `json:"schemaVersion"`
		MediaType     string          `json:"mediaType"`
		Manifests     json.RawMessage `json:"manifests"`
	}
	var refs []v1.Descriptor
	if media != v1.MediaTypeImageIndex || json.Unmarshal(data, &index) != nil || index.SchemaVersion != 2 || index.MediaType != v1.MediaTypeImageIndex || json.Unmarshal(index.Manifests, &refs) != nil {
		return nil, fmt.Errorf("invalid referrers index for %s", source.Name())
	}
	return refs, nil
}

// ConfigBlob uses the same proxy-first policy as node image pulls.
func (c *Client) ConfigBlob(ctx context.Context, reference, proxy string) ([]byte, string, error) {
	if proxy != "" {
		data, media, err := c.metadata(ctx, reference, "blobs", true, proxy)
		if err == nil || ctx.Err() != nil {
			return data, media, err
		}
	}
	return c.Metadata(ctx, reference, "blobs", false)
}

// Manifest preserves the original registry response, including multi-platform indexes.
func (c *Client) Manifest(ctx context.Context, ref name.Reference, proxy string) (*remote.Descriptor, error) {
	get := func(target name.Reference, via string) (*remote.Descriptor, error) {
		return remote.Get(target, c.remoteOptions(ctx, via)...)
	}
	if proxy != "" {
		target, err := name.ParseReference(ref.Name(), name.Insecure)
		if err != nil {
			return nil, err
		}
		desc, err := get(target, proxy)
		if err == nil || ctx.Err() != nil {
			return desc, err
		}
	}
	return get(ref, "")
}
