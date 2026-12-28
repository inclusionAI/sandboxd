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
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	remoteTransport "github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// Sources is an opt-in per-repository mirror and its independent read-only owners.
// The last resort is the original registry using its own credentials.
type Sources struct {
	CA, Cert, Key string
	Mirrors       map[string]string
	Repositories  []string
	Routes        map[string][]string
	endpoints     []string
}

// PullSources returns the configured mirror and owners for the image's repository.
// A missing or invalid route leaves the caller on the original registry path.
func PullSources(image string) *Sources {
	path := os.Getenv("SANDBOXD_PULL_CONFIG")
	if path == "" {
		return nil
	}
	ref, err := name.ParseReference(NormalizeImageRef(image))
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(path)
	var g Sources
	if err != nil || json.Unmarshal(b, &g) != nil || !slices.Contains(g.Repositories, ref.Context().Name()) {
		return nil
	}
	cache := g.Mirrors[ref.Context().RegistryStr()]
	owners := g.Routes[ref.Context().Name()]
	if len(owners) == 0 || len(owners) > 2 {
		return nil
	}
	g.endpoints = []string{cache}
	for _, owner := range owners {
		if !slices.Contains(g.endpoints, owner) {
			g.endpoints = append(g.endpoints, owner)
		}
	}
	if len(g.endpoints) < 2 {
		return nil
	}
	for _, ep := range g.endpoints {
		u, err := url.Parse(ep)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || ep != "https://"+u.Host || u.User != nil {
			return nil
		}
	}
	return &g
}

type sourceTransport struct {
	base                 *http.Transport
	endpoint, host, repo string
}

func (t sourceTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != t.host || (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
		(r.URL.Path != "/v2/" && !strings.HasPrefix(r.URL.Path, "/v2/"+t.repo+"/")) {
		return nil, errors.New("unexpected mirror request")
	}
	q := r.Clone(r.Context())
	q.URL.Scheme = "https"
	q.URL.Host = strings.TrimPrefix(t.endpoint, "https://")
	q.Host = t.host
	q.Header.Del("Authorization")
	q.Header.Del("Proxy-Authorization")
	q.Header.Del("Cookie")
	resp, err := t.base.RoundTrip(q)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 == 3 || resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return nil, errors.New("unexpected mirror redirect or authentication challenge")
	}
	return resp, nil
}

// Try runs one bounded attempt per endpoint. A failed config or layer fetch
// restarts the whole attempt at the next endpoint with the same pinned digest.
func (g *Sources) Try(ctx context.Context, limit time.Duration, fn func(context.Context, string) error) bool {
	for _, ep := range g.endpoints {
		if ctx.Err() != nil {
			return false
		}
		c := breakerFor(ep)
		if !c.allow(time.Now()) {
			continue
		}
		budget := limit
		if d, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(d)/2)
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		err := fn(attempt, ep)
		cancel()
		var response *remoteTransport.Error
		miss := errors.As(err, &response) && response.StatusCode == http.StatusNotFound
		c.finish(err != nil && !miss && ctx.Err() == nil, time.Now())
		if err == nil {
			return true
		}
	}
	return false
}

type circuit struct {
	mu       sync.Mutex
	failures int
	until    time.Time
	probing  bool
}

var circuits sync.Map

func breakerFor(ep string) *circuit {
	v, _ := circuits.LoadOrStore(ep, &circuit{})
	return v.(*circuit)
}

func (c *circuit) allow(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.until.IsZero() {
		return true
	}
	if now.Before(c.until) || c.probing {
		return false
	}
	c.probing = true
	return true
}

func (c *circuit) finish(failed bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.until.IsZero() && !c.probing {
		return
	}
	c.probing = false
	if !failed {
		c.failures = 0
		c.until = time.Time{}
		return
	}
	c.failures++
	if c.failures >= 3 {
		c.until = now.Add(5 * time.Second)
	}
}

// Image uses a separate trust store and never shares the origin keychain.
func (g *Sources) Image(ctx context.Context, image, endpoint string) (v1.Image, error) {
	ref, err := name.ParseReference(NormalizeImageRef(image))
	if err != nil {
		return nil, err
	}
	if !slices.Contains(g.Repositories, ref.Context().Name()) || !slices.Contains(g.endpoints, endpoint) {
		return nil, errors.New("repository outside source scope")
	}
	ca, err := os.ReadFile(g.CA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid source CA")
	}
	cert, err := tls.LoadX509KeyPair(g.Cert, g.Key)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext,
		TLSHandshakeTimeout:   500 * time.Millisecond,
		IdleConnTimeout:       10 * time.Second,
		ResponseHeaderTimeout: time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      roots,
			Certificates: []tls.Certificate{cert},
		},
	}
	transport := sourceTransport{
		base:     tr,
		endpoint: endpoint,
		host:     ref.Context().RegistryStr(),
		repo:     ref.Context().RepositoryStr(),
	}
	return remote.Image(ref,
		remote.WithContext(ctx),
		remote.WithTransport(transport),
		remote.WithPlatform(v1.Platform{OS: runtime.GOOS, Architecture: runtime.GOARCH}),
		remote.WithRetryBackoff(remote.Backoff{Steps: 1}),
		remote.WithRetryStatusCodes(),
	)
}
