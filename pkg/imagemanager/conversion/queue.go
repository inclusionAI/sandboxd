// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

// Package conversion submits best-effort Nydus conversions to buildctl-daemon.
package conversion

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/sirupsen/logrus"
)

// NydusSuffix is appended by buildctl-daemon when image_type is nydus.
const NydusSuffix = "_nydus_v3"

// SourceLabel binds generated siblings to the immutable FROM manifest.
const SourceLabel = "io.akernel.nydus.source-digest"

type Config struct {
	Enabled           bool   `toml:"enabled" json:"enabled"`
	BuildkitEndpoint  string `toml:"buildkit_endpoint" json:"buildkitEndpoint"`
	BuildkitTokenFile string `toml:"buildkit_token_file" json:"buildkitTokenFile"`
}

type job struct {
	source string // Pinned OCI reference used in FROM.
	target string // Base tag, before buildctl-daemon adds NydusSuffix.
}

// Queue owns a single background submitter. Its lifetime is independent of
// individual mount contexts. Registry probes remain the source of readiness.
type Queue struct {
	endpoint  string
	tokenFile string
	client    *http.Client
	jobs      chan job
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	mu      sync.Mutex
	pending map[job]bool
	recent  *simplelru.LRU[job, time.Time]
}

func New(cfg Config) (*Queue, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	u, err := url.Parse(cfg.BuildkitEndpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("image conversion requires an HTTP(S) buildkit_endpoint without credentials, query or fragment")
	}
	if strings.TrimSpace(cfg.BuildkitTokenFile) == "" {
		return nil, errors.New("image conversion requires buildkit_token_file")
	}
	recent, err := simplelru.NewLRU[job, time.Time](1024, nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	q := &Queue{
		endpoint:  u.JoinPath("v1/builds").String(),
		tokenFile: cfg.BuildkitTokenFile,
		client: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{IdleConnTimeout: 30 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		jobs:    make(chan job, 64),
		ctx:     ctx,
		cancel:  cancel,
		pending: make(map[job]bool),
		recent:  recent,
	}
	q.wg.Go(q.run)
	return q, nil
}

// Enqueue never waits for BuildKit or queue capacity. Later misses can retry
// work skipped under load. Only the source repository may receive the result.
func (q *Queue) Enqueue(sourceDigestRef, targetTagRef string) {
	if q == nil || q.ctx.Err() != nil {
		return
	}
	source, err := name.NewDigest(sourceDigestRef)
	if err != nil {
		return
	}
	target, err := name.NewTag(targetTagRef, name.StrictValidation)
	if err != nil || source.Context().Name() != target.Context().Name() ||
		strings.HasSuffix(target.TagStr(), NydusSuffix) || len(target.TagStr())+len(NydusSuffix) > 128 {
		return
	}
	j := job{source: source.Name(), target: targetTagRef}
	q.mu.Lock()
	defer q.mu.Unlock()
	if until, ok := q.recent.Peek(j); q.pending[j] || (ok && time.Now().Before(until)) {
		return
	}
	select {
	case q.jobs <- j:
		q.pending[j] = true
	default:
		// A saturated conversion queue must not delay an OCI mount.
	}
}

func (q *Queue) run() {
	for {
		select {
		case <-q.ctx.Done():
			return
		case j := <-q.jobs:
			if q.ctx.Err() != nil {
				return
			}
			err := q.submit(j)
			cooldown := 10 * time.Minute
			if err != nil {
				cooldown = 30 * time.Second
				if q.ctx.Err() == nil {
					logrus.WithError(err).Warnf("Nydus conversion submission failed for %s", j.target)
				}
			} else {
				logrus.Infof("Nydus conversion accepted for %s", j.target)
			}
			q.mu.Lock()
			delete(q.pending, j)
			q.recent.Add(j, time.Now().Add(cooldown))
			q.mu.Unlock()
		}
	}
}

// Close also interrupts in-flight submission without waiting for the build.
func (q *Queue) Close() {
	if q != nil {
		q.cancel()
		q.wg.Wait()
		q.client.CloseIdleConnections()
	}
}

func (q *Queue) submit(j job) error {
	// Reopen the projected Secret for every request so rotation takes effect.
	data, err := os.ReadFile(q.tokenFile)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(data))
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return errors.New("invalid BuildKit token file")
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("image", j.target); err != nil {
		return err
	}
	if err := form.WriteField("image_type", "nydus"); err != nil {
		return err
	}
	if err := form.WriteField("sync", "false"); err != nil {
		return err
	}
	part, err := form.CreateFormFile("file", "source.zip")
	if err != nil {
		return err
	}
	archive := zip.NewWriter(part)
	dockerfile, err := archive.Create("Dockerfile")
	if err != nil {
		return err
	}
	_, digest, _ := strings.Cut(j.source, "@")
	if _, err := fmt.Fprintf(dockerfile, "FROM %s\nLABEL %s=%s\n", j.source, SourceLabel, digest); err != nil {
		return err
	}
	if err := archive.Close(); err != nil {
		return err
	}
	if err := form.Close(); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(q.ctx, http.MethodPost, q.endpoint, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := q.client.Do(req)
	if err != nil {
		// Never log transport errors containing server-controlled text.
		return errors.New("BuildKit submission request failed")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("BuildKit submission returned HTTP %d", resp.StatusCode)
	}
	return nil
}
