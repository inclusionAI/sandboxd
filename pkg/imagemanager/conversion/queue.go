// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

// Package conversion submits best-effort Nydus builds to buildctl-daemon.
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
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/sirupsen/logrus"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

// BuildKit appends NydusSuffix to the submitted base tag for image_type=nydus.
const NydusSuffix = "_nydus_v3"
const SourceLabel = "io.akernel.nydus.source-digest"

type Config struct {
	Enabled           bool   `toml:"enabled" json:"enabled"`
	BuildkitEndpoint  string `toml:"buildkit_endpoint" json:"buildkitEndpoint"`
	BuildkitTokenFile string `toml:"buildkit_token_file" json:"buildkitTokenFile"`
}

// The worker confirms the miss again and resolves a safe, immutable FROM.
type resolveSource func(context.Context, name.Tag, string) (v1.Hash, error)

type Queue struct {
	endpoint  string
	tokenFile string
	client    http.Client
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	jobs      chan name.Tag
	resolve   resolveSource

	mu      sync.Mutex
	pending map[string]bool
	recent  *simplelru.LRU[string, time.Time]
}

func New(cfg Config, resolve resolveSource) (*Queue, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if resolve == nil {
		return nil, errors.New("image conversion requires a source resolver")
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
		endpoint:  u.JoinPath("v1/builds").String(),
		tokenFile: cfg.BuildkitTokenFile,
		client: http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{IdleConnTimeout: 30 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		ctx:     ctx,
		cancel:  cancel,
		jobs:    make(chan name.Tag, 64),
		resolve: resolve,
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
	key := tag.Name()
	q.mu.Lock()
	defer q.mu.Unlock()
	if until, _ := q.recent.Peek(key); q.pending[key] || time.Now().Before(until) {
		return
	}
	select {
	case q.jobs <- tag:
		q.pending[key] = true
	default:
	}
}

func (q *Queue) run() {
	for {
		select {
		case <-q.ctx.Done():
			return
		case tag := <-q.jobs:
			if q.ctx.Err() != nil {
				return
			}
			if err := q.submit(tag); err != nil && q.ctx.Err() == nil {
				logrus.WithError(err).Warnf("Nydus submission failed for %s", tag.Name())
			}
			// An accepted build may still be running, even after a lost reply.
			q.mu.Lock()
			delete(q.pending, tag.Name())
			q.recent.Add(tag.Name(), time.Now().Add(time.Minute))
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

func (q *Queue) submit(tag name.Tag) error {
	ctx, cancel := context.WithTimeout(q.ctx, 15*time.Second)
	defer cancel()
	digest, err := q.resolve(ctx, tag, NydusSuffix)
	if err != nil {
		return errors.New("cannot verify conversion source or destination")
	}
	if digest.Algorithm != "sha256" || ctx.Err() != nil {
		return nil
	}
	req, err := q.buildRequest(ctx, tag, digest)
	if err != nil {
		return err
	}
	token, err := readToken(q.tokenFile)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := q.client.Do(req)
	if err != nil {
		return errors.New("BuildKit request failed")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("BuildKit returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (q *Queue) buildRequest(ctx context.Context, tag name.Tag, digest v1.Hash) (*http.Request, error) {
	source := tag.Context().Digest(digest.String()).Name()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for key, value := range map[string]string{
		"image": tag.Name(), "image_type": "nydus", "sync": "false", "mode": "default_mode",
		"retry": "0", "timeout_seconds": "1800",
	} {
		if err := form.WriteField(key, value); err != nil {
			return nil, err
		}
	}
	part, err := form.CreateFormFile("file", "source.zip")
	if err != nil {
		return nil, err
	}
	archive := zip.NewWriter(part)
	dockerfile, err := archive.Create("Dockerfile")
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(dockerfile, "FROM %s\nLABEL %s=%s\n", source, SourceLabel, digest); err != nil {
		return nil, err
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	if err := form.Close(); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, q.endpoint, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	return req, nil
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
