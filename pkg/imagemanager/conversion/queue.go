// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

// Package conversion submits best-effort Nydus builds to buildctl-daemon.
package conversion

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/sirupsen/logrus"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

// BuildKit appends NydusSuffix to the submitted base tag for image_type=nydus.
const NydusSuffix = "_nydus_v3"

type Config struct {
	BuildkitAPIVersion         string   `toml:"buildkit_api_version" json:"buildkitApiVersion"`
	DigestReferrerRepositories []string `toml:"digest_referrer_repositories" json:"digestReferrerRepositories"`
	Enabled                    bool     `toml:"enabled" json:"enabled"`
	BuildkitEndpoint           string   `toml:"buildkit_endpoint" json:"buildkitEndpoint"`
	BuildkitTokenFile          string   `toml:"buildkit_token_file" json:"buildkitTokenFile"`
}

type Queue struct {
	endpoint  string
	v2        bool
	tokenFile string
	client    http.Client
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	jobs      chan string

	mu      sync.Mutex
	pending map[string]bool
	recent  *simplelru.LRU[string, time.Time]
}

func New(cfg Config) (*Queue, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	version := cfg.BuildkitAPIVersion
	if version == "" {
		version = "v1"
	}
	if version != "v1" && version != "v2" {
		return nil, errors.New("invalid BuildKit API version")
	}
	u, err := url.Parse(cfg.BuildkitEndpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("invalid BuildKit service endpoint")
	}
	if strings.TrimSpace(cfg.BuildkitTokenFile) == "" {
		return nil, errors.New("image conversion requires buildkit_token_file")
	}
	recent, err := simplelru.NewLRU[string, time.Time](1024, nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	q := &Queue{
		endpoint:  u.JoinPath(version, "conversions").String(),
		v2:        version == "v2",
		tokenFile: cfg.BuildkitTokenFile,
		client: http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{IdleConnTimeout: 30 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		ctx:     ctx,
		cancel:  cancel,
		jobs:    make(chan string, 4096),
		pending: make(map[string]bool),
		recent:  recent,
	}
	q.wg.Go(q.run)
	return q, nil
}

// EnqueueMissing never waits for BuildKit or queue capacity. Only the
// expected sibling manifest may trigger a build, never a generic 404.
func (q *Queue) EnqueueMissing(image string, probeErr error) {
	if q == nil || q.ctx.Err() != nil {
		return
	}
	ref := imageregistry.NormalizeImageRef(image)
	tag, err := name.NewTag(ref)
	if err != nil || !strings.HasSuffix(ref, ":"+tag.TagStr()) ||
		strings.HasSuffix(tag.TagStr(), NydusSuffix) || len(tag.TagStr())+len(NydusSuffix) > 128 ||
		!imageregistry.MissingManifest(probeErr, tag.Context().Tag(tag.TagStr()+NydusSuffix)) {
		return
	}
	q.enqueue(tag.Name())
}

// EnqueueDigest is called only after a complete, successful referrers
// lookup on a trusted repository. The v1 API only accepts source tags.
func (q *Queue) EnqueueDigest(source name.Digest) {
	if q != nil && q.v2 && q.ctx.Err() == nil {
		q.enqueue(source.Name())
	}
}

func (q *Queue) enqueue(key string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if until, _ := q.recent.Peek(key); q.pending[key] || time.Now().Before(until) {
		return
	}
	select {
	case q.jobs <- key:
		q.pending[key] = true
	default:
	}
}

func (q *Queue) run() {
	for {
		select {
		case <-q.ctx.Done():
			return
		case image := <-q.jobs:
			if q.ctx.Err() != nil {
				return
			}
			if err := q.submit(image); err != nil && q.ctx.Err() == nil {
				logrus.WithError(err).Warnf("Nydus submission failed for %s", image)
			}
			// An accepted build may still be running, even after a lost reply.
			q.mu.Lock()
			delete(q.pending, image)
			q.recent.Add(image, time.Now().Add(time.Minute))
			q.mu.Unlock()
		}
	}
}

func (q *Queue) Close() {
	if q != nil {
		q.cancel()
		q.wg.Wait()
		q.client.CloseIdleConnections()
	}
}

func (q *Queue) submit(image string) error {
	body, err := json.Marshal(map[string]string{"image": image, "image_type": "nydus"})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(q.ctx, http.MethodPost, q.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	token, err := readToken(q.tokenFile)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := q.client.Do(req)
	if err != nil {
		return errors.New("BuildKit request failed")
	}
	// Drain small task responses for connection reuse. Build completion is asynchronous.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<10))
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("BuildKit returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Reopen the mounted secret for rotation. A FIFO must not block shutdown.
func readToken(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", errors.New("invalid BuildKit token file")
	}
	const maxToken = 16 << 10
	data, err := io.ReadAll(io.LimitReader(f, maxToken+1))
	token := strings.TrimSpace(string(data))
	if err != nil || len(data) > maxToken || token == "" || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("invalid BuildKit token file")
	}
	return token, nil
}
