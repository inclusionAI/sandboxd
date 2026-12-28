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

package imageregistry

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	registrytransport "github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/registryauth"
)

// RegistryAuthEntry represents authentication credentials for a registry.
type RegistryAuthEntry = registryauth.Entry

// RegistryAuthsConfig maps registry hosts/repos to their authentication credentials.
type RegistryAuthsConfig = registryauth.Config

const (
	maxRegistryConnsPerHost     = 32
	maxRegistryIdleConnsPerHost = 32
	maxRegistryIdleConns        = maxRegistryIdleConnsPerHost * 2
)

// Client handles image fetching from container registries with authentication.
type Client struct {
	registrySchemes    map[string]string // Immutable operator-selected transport by registry authority.
	metadataMu         sync.Mutex
	metadataAuth       map[string]http.RoundTripper
	keychain           authn.Keychain
	transportCache     map[string]*registryTransport
	transportCacheLock sync.RWMutex
}

// NewClient creates a registry client by loading credentials from registry_auths.json.
func NewClient(registryAuthsPath string) (*Client, error) {
	return NewClientWithRegistrySchemes(registryAuthsPath, nil)
}

// NewClientWithRegistrySchemes applies only operator-owned, exact-authority policy.
// It does not accept guest-selected transport or change unrelated registries.
func NewClientWithRegistrySchemes(registryAuthsPath string, schemes map[string]string) (*Client, error) {
	policy := make(map[string]string, len(schemes))
	for host, scheme := range schemes {
		if host == "" || strings.ContainsAny(host, "/@?#") || (scheme != "http" && scheme != "https") {
			return nil, fmt.Errorf("invalid operator Registry transport policy")
		}
		registry, err := name.NewRegistry(host, name.StrictValidation)
		if err != nil {
			return nil, err
		}
		key := registry.Name()
		if previous, ok := policy[key]; ok && previous != scheme {
			return nil, fmt.Errorf("conflicting Registry transport for %s", key)
		}
		policy[key] = scheme
	}
	if registryAuthsPath == "" {
		return &Client{
			registrySchemes: policy,
			keychain:        &registryKeychain{},
			transportCache:  make(map[string]*registryTransport),
		}, nil
	}

	auths, err := registryauth.Load(registryAuthsPath)
	if err != nil {
		return nil, err
	}

	return &Client{
		registrySchemes: policy,
		keychain:        &registryKeychain{auths: auths},
		transportCache:  make(map[string]*registryTransport),
	}, nil
}

// RegistryScheme returns an explicit operator policy, never a hostname heuristic.
func (c *Client) RegistryScheme(imageRef string) (string, bool) {
	if c == nil {
		return "", false
	}
	ref, err := name.ParseReference(NormalizeImageRef(imageRef))
	if err != nil {
		return "", false
	}
	scheme, ok := c.registrySchemes[ref.Context().RegistryStr()]
	return scheme, ok
}

// NormalizeImageRef removes protocol prefixes and returns a canonical image reference.
func NormalizeImageRef(imageRef string) string {
	ref := strings.TrimPrefix(imageRef, "https://")
	ref = strings.TrimPrefix(ref, "http://")
	return ref
}

// MissingManifest excludes auth errors, ambiguous 404s and missing child manifests.
func MissingManifest(err error, tag name.Tag) bool {
	var resp *registrytransport.Error
	if !errors.As(err, &resp) || resp.StatusCode != http.StatusNotFound || len(resp.Errors) == 0 ||
		resp.Request == nil || resp.Request.URL == nil || resp.Request.Method != http.MethodGet ||
		!strings.EqualFold(resp.Request.URL.Host, tag.Context().RegistryStr()) ||
		resp.Request.URL.Path != "/v2/"+tag.Context().RepositoryStr()+"/manifests/"+tag.TagStr() {
		return false
	}
	for _, diagnostic := range resp.Errors {
		if diagnostic.Code != registrytransport.ManifestUnknownErrorCode {
			return false
		}
	}
	return true
}

// FetchImageWithFallback fetches through an optional proxy, then the origin.
// Both attempts obey explicit operator transport policy when configured.
func (c *Client) FetchImageWithFallback(ctx context.Context, imageRef string, proxyURL string) (v1.Image, error) {
	normalized := NormalizeImageRef(imageRef)

	if proxyURL != "" {
		img, err := c.FetchImage(ctx, normalized, proxyURL, true)
		if err == nil {
			return img, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		logrus.Warnf("failed to fetch image %s via proxy, fallback to origin: %v", imageRef, err)
	}

	return c.FetchImage(ctx, normalized, "", false)
}

// Resolve metadata and backing images for the same native platform.
func (c *Client) remoteOptions(ctx context.Context, proxy string) []remote.Option {
	var tr http.RoundTripper = c.getOrCreateTransport(proxy)
	// Bootstrap preparation already owns retries and their deadline.
	if _, bootstrap := ctx.Value(rateLimitCancelKey{}).(context.CancelCauseFunc); !bootstrap {
		tr = pullTransport{tr}
	}
	return append(imageOptions(ctx, tr), remote.WithAuthFromKeychain(c.keychain))
}

func imageOptions(ctx context.Context, tr http.RoundTripper) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx),
		remote.WithPlatform(v1.Platform{OS: runtime.GOOS, Architecture: runtime.GOARCH}),
		remote.WithTransport(tr),
		remote.WithRetryBackoff(remote.Backoff{Steps: 1}),
		remote.WithRetryStatusCodes(),
	}
}

// go-containerregistry sleeps through cancellation. Keep its three read
// attempts and jitter, but let the pull deadline interrupt either wait.
type pullTransport struct{ http.RoundTripper }

func (t pullTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return t.RoundTripper.RoundTrip(req)
	}
	ctx := req.Context()
	backoff := remote.Backoff{Duration: time.Second, Factor: 3, Jitter: 0.1, Steps: 2}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := t.RoundTripper.RoundTrip(req)
		if backoff.Steps == 0 || !retryPull(resp, err) {
			return resp, err
		}
		if resp != nil {
			resp.Body.Close()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff.Step()):
		}
	}
}

func retryPull(resp *http.Response, err error) bool {
	if err != nil {
		temp, ok := err.(interface{ Temporary() bool })
		return ok && temp.Temporary() && !errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) ||
			errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed)
	}
	switch resp.StatusCode {
	case 408, 499, 500, 502, 503, 504, 522:
		return true
	}
	return false
}

// FetchImage fetches an image from the registry with authentication and optional proxy.
func (c *Client) FetchImage(ctx context.Context, imageRef string, proxyURL string, useHTTP bool) (v1.Image, error) {
	if c == nil {
		return nil, fmt.Errorf("registry client is nil")
	}

	stageStart := time.Now()
	parseOpts := []name.Option{}
	if scheme, ok := c.RegistryScheme(imageRef); ok {
		useHTTP = scheme == "http"
	}
	if useHTTP {
		parseOpts = append(parseOpts, name.Insecure)
	}
	ref, err := name.ParseReference(imageRef, parseOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to parse image reference %s: %w", imageRef, err)
	}
	parseDuration := time.Since(stageStart)

	stageStart = time.Now()
	options := c.remoteOptions(ctx, proxyURL)
	transportDuration := time.Since(stageStart)

	stageStart = time.Now()
	img, err := remote.Image(ref, options...)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch image %s: %w", imageRef, ClassifyError(err))
	}
	fetchDuration := time.Since(stageStart)

	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent("fetch_image_details",
			trace.WithAttributes(
				attribute.Int64("parse_reference_ms", parseDuration.Milliseconds()),
				attribute.Int64("setup_transport_ms", transportDuration.Milliseconds()),
				attribute.Int64("registry_fetch_ms", fetchDuration.Milliseconds()),
			),
		)
	}

	return img, nil
}

func (c *Client) getOrCreateTransport(proxyURL string) *registryTransport {
	cacheKey := proxyURL

	c.transportCacheLock.RLock()
	if transport, exists := c.transportCache[cacheKey]; exists {
		c.transportCacheLock.RUnlock()
		return transport
	}
	c.transportCacheLock.RUnlock()

	c.transportCacheLock.Lock()
	defer c.transportCacheLock.Unlock()

	if transport, exists := c.transportCache[cacheKey]; exists {
		return transport
	}

	transport := &registryTransport{
		base: newRegistryBaseTransport(proxyURL), registrySchemes: c.registrySchemes, usingProxy: proxyURL != "",
	}
	c.transportCache[cacheKey] = transport
	return transport
}

func newRegistryBaseTransport(proxyURL string) *http.Transport {
	transport := remote.DefaultTransport.(*http.Transport).Clone()
	transport.MaxConnsPerHost = maxRegistryConnsPerHost
	transport.MaxIdleConnsPerHost = maxRegistryIdleConnsPerHost
	transport.MaxIdleConns = maxRegistryIdleConns
	// TODO: honor the registry skip_verify setting instead of applying this
	// behavior to every HTTPS registry.
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	if proxyURL == "" {
		return transport
	}

	proxyURLParsed, err := url.Parse(proxyURL)
	if err != nil {
		logrus.Warnf("Failed to parse proxy URL %s: %v", proxyURL, err)
		return transport
	}

	transport.Proxy = http.ProxyURL(proxyURLParsed)
	transport.OnProxyConnectResponse = func(ctx context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
		return cancelOnRateLimit(ctx, resp, true)
	}
	return transport
}

type registryTransport struct {
	base            *http.Transport
	roundTripper    http.RoundTripper
	registrySchemes map[string]string
	usingProxy      bool
}

func (t *registryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var conn net.Conn
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			conn = info.Conn
		},
	}
	req = req.Clone(httptrace.WithClientTrace(req.Context(), trace))
	// The upstream name/transport library probes HTTPS even for name.Insecure,
	// and permits HTTP fallback for private IPs and loopback. Enforce explicit
	// operator policy at the wire boundary, including lazy reads and retries.
	// Clone preserves the caller's request; other authorities keep their defaults.
	if scheme, ok := t.registrySchemes[req.URL.Host]; ok {
		req.URL.Scheme = scheme
	}

	roundTripper := t.roundTripper
	if roundTripper == nil {
		roundTripper = t.base
	}

	resp, err := roundTripper.RoundTrip(req)
	if err != nil {
		// The transport cancels the request stream itself. Closing a shared
		// HTTP/2 connection here would cancel unrelated image consumers.
		if conn != nil && req.Context().Err() == nil {
			_ = conn.Close()
		}
		return nil, err
	}

	if err := cancelOnRateLimit(req.Context(), resp, t.usingProxy); err != nil {
		_ = resp.Body.Close()
		return nil, err
	}

	if shouldCloseConnOnServerError(resp) && conn != nil {
		resp.Body = &closeConnBody{
			ReadCloser: resp.Body,
			conn:       conn,
		}
		resp.Close = true
	}
	resp.Body = &registryResponseBody{ReadCloser: resp.Body, ctx: req.Context()}

	return resp, nil
}

// RateLimitError identifies the source of a registry HTTP 429.
type RateLimitError struct {
	Proxy      bool
	RetryAfter string
}

func (e *RateLimitError) Error() string {
	source := "registry or upstream"
	if e.Proxy {
		source = "Dragonfly proxy"
	}
	if e.RetryAfter != "" {
		return fmt.Sprintf("%s returned HTTP 429 (Retry-After: %q)", source, e.RetryAfter)
	}
	return source + " returned HTTP 429"
}

func (e *RateLimitError) Unwrap() error { return errord.ErrResourceExhausted }

type rateLimitCancelKey struct{}

// WithRateLimitCancellation scopes a pull attempt that stops at the first 429.
// The cause survives registry authentication probes and lazy layer reads.
func WithRateLimitCancellation(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(parent)
	return context.WithValue(ctx, rateLimitCancelKey{}, cancel), func() { cancel(nil) }
}

func cancelOnRateLimit(ctx context.Context, resp *http.Response, usingProxy bool) error {
	cancel, ok := ctx.Value(rateLimitCancelKey{}).(context.CancelCauseFunc)
	if !ok || resp.StatusCode != http.StatusTooManyRequests {
		return nil
	}
	err := &RateLimitError{
		Proxy:      usingProxy && resp.Header.Get("X-Dragonfly-Error-Type") == "proxy",
		RetryAfter: resp.Header.Get("Retry-After"),
	}
	cancel(err)
	return err
}

// A server can finish a response body as it observes a canceled request. Keep
// that EOF from being interpreted as a successful, potentially empty manifest.
type registryResponseBody struct {
	io.ReadCloser
	ctx context.Context
}

func (b *registryResponseBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := b.ReadCloser.Read(p)
	if ctxErr := b.ctx.Err(); ctxErr != nil {
		return n, ctxErr
	}
	return n, err
}

func shouldCloseConnOnServerError(resp *http.Response) bool {
	return resp != nil &&
		resp.StatusCode >= http.StatusInternalServerError &&
		resp.ProtoMajor == 1
}

type closeConnBody struct {
	io.ReadCloser
	conn      net.Conn
	closeOnce sync.Once
}

func (b *closeConnBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.closeConn()
	}
	return n, err
}

func (b *closeConnBody) Close() error {
	err := b.ReadCloser.Close()
	b.closeConn()
	return err
}

func (b *closeConnBody) closeConn() {
	b.closeOnce.Do(func() {
		_ = b.conn.Close()
	})
}

type registryKeychain struct {
	auths RegistryAuthsConfig
}

func (k *registryKeychain) Resolve(res authn.Resource) (authn.Authenticator, error) {
	host := res.RegistryStr()
	candidates := []string{host}
	if host == name.DefaultRegistry {
		candidates = append(candidates, "docker.io")
	}

	for _, candidate := range candidates {
		if entry, ok := k.auths[candidate]; ok && entry.Auth != "" {
			return authn.FromConfig(authn.AuthConfig{Auth: entry.Auth}), nil
		}
		for key, entry := range k.auths {
			if strings.HasPrefix(key, candidate+"/") && entry.Auth != "" {
				return authn.FromConfig(authn.AuthConfig{Auth: entry.Auth}), nil
			}
		}
	}

	return authn.Anonymous, nil
}

// ClassifyError retains registry rejection causes across image preparation.
// A registry HTTP rejection is distinct from a connection failure or deadline.
func ClassifyError(err error) error {
	var response *registrytransport.Error
	if !errors.As(err, &response) {
		return err
	}
	var kind error
	switch response.StatusCode {
	case http.StatusBadRequest:
		kind = errord.ErrInvalidArgument
	case http.StatusUnauthorized:
		kind = errord.ErrUnauthenticated
	case http.StatusForbidden:
		kind = errord.ErrPermissionDenied
	case http.StatusNotFound:
		kind = errord.ErrNotFound
	case http.StatusTooManyRequests:
		kind = errord.ErrResourceExhausted
	case http.StatusServiceUnavailable, http.StatusBadGateway:
		kind = errord.ErrUnavailable
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		kind = context.DeadlineExceeded
	default:
		return err
	}
	if errors.Is(err, kind) {
		return err
	}
	return fmt.Errorf("%w: %w", kind, err)
}
