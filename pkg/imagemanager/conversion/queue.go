// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

// Package conversion submits best-effort Nydus conversions to buildctl-daemon.
package conversion

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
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

type queuedJob struct {
	job
	taskID string
}

type recentTask struct {
	id    string
	until time.Time
}

type buildTask struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

var validTaskID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Queue owns a single background submitter. Its lifetime is independent of
// individual mount contexts. Registry probes remain the source of readiness.
type Queue struct {
	endpoint  string
	tokenFile string
	client    *http.Client
	jobs      chan queuedJob
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	mu      sync.Mutex
	pending map[job]bool
	recent  *simplelru.LRU[job, recentTask]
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
	recent, err := simplelru.NewLRU[job, recentTask](1024, nil)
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
		jobs:    make(chan queuedJob, 64),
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
	previous, _ := q.recent.Get(j)
	if q.pending[j] || time.Now().Before(previous.until) {
		return
	}
	select {
	case q.jobs <- queuedJob{job: j, taskID: previous.id}:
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
			id, err := q.process(j)
			cooldown := 10 * time.Minute
			if err != nil || id == "" {
				cooldown = 30 * time.Second
			}
			if err != nil && q.ctx.Err() == nil {
				logrus.WithError(err).Warnf("Nydus conversion request failed for %s", j.target)
			}
			q.mu.Lock()
			delete(q.pending, j.job)
			q.recent.Add(j.job, recentTask{id: id, until: time.Now().Add(cooldown)})
			q.mu.Unlock()
		}
	}
}

// Reconcile a previous acceptance only on a fresh registry miss. Do not
// publish a second job when the first is running or its status is unknown.
func (q *Queue) process(j queuedJob) (string, error) {
	if j.taskID != "" {
		req, err := http.NewRequestWithContext(q.ctx, http.MethodGet, q.endpoint+"/"+j.taskID, nil)
		if err != nil {
			return j.taskID, err
		}
		task, err := q.do(req, http.StatusOK)
		if err != nil {
			return j.taskID, err
		}
		if task.ID != "" {
			if task.ID != j.taskID {
				return j.taskID, errors.New("BuildKit task ID mismatch")
			}
			switch task.Status {
			case "queued", "running":
				return j.taskID, nil
			case "succeeded":
				// Let registry publication propagate before a new miss can retry.
				return "", nil
			case "failed", "canceled":
				// Retry below, as for a task expired from the server.
			default:
				return j.taskID, errors.New("unknown BuildKit task state")
			}
		}
	}
	task, err := q.submit(j.job)
	if err != nil {
		return "", err
	}
	logrus.Infof("Nydus conversion accepted for %s (task %s)", j.target, task.ID)
	return task.ID, nil
}

// Close also interrupts in-flight submission without waiting for the build.
func (q *Queue) Close() {
	if q != nil {
		q.cancel()
		q.wg.Wait()
		q.client.CloseIdleConnections()
	}
}

func (q *Queue) submit(j job) (buildTask, error) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("image", j.target); err != nil {
		return buildTask{}, err
	}
	if err := form.WriteField("image_type", "nydus"); err != nil {
		return buildTask{}, err
	}
	if err := form.WriteField("sync", "false"); err != nil {
		return buildTask{}, err
	}
	part, err := form.CreateFormFile("file", "source.zip")
	if err != nil {
		return buildTask{}, err
	}
	archive := zip.NewWriter(part)
	dockerfile, err := archive.Create("Dockerfile")
	if err != nil {
		return buildTask{}, err
	}
	_, digest, _ := strings.Cut(j.source, "@")
	if _, err := fmt.Fprintf(dockerfile, "FROM %s\nLABEL %s=%s\n", j.source, SourceLabel, digest); err != nil {
		return buildTask{}, err
	}
	if err := archive.Close(); err != nil {
		return buildTask{}, err
	}
	if err := form.Close(); err != nil {
		return buildTask{}, err
	}

	req, err := http.NewRequestWithContext(q.ctx, http.MethodPost, q.endpoint, &body)
	if err != nil {
		return buildTask{}, err
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	return q.do(req, http.StatusAccepted)
}

func readToken(path string) (string, error) {
	// Reopen projected Secret symlinks for rotation. O_NONBLOCK permits
	// rejecting FIFOs without hanging the worker or queue shutdown.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	const maxTokenBytes = 16 << 10
	if !info.Mode().IsRegular() || info.Size() > maxTokenBytes {
		return "", errors.New("invalid BuildKit token file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if len(data) > maxTokenBytes || token == "" || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("invalid BuildKit token file")
	}
	return token, nil
}

func (q *Queue) do(req *http.Request, expected int) (buildTask, error) {
	token, err := readToken(q.tokenFile)
	if err != nil {
		return buildTask{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := q.client.Do(req)
	if err != nil {
		// Never log transport errors containing server-controlled text.
		return buildTask{}, errors.New("BuildKit request failed")
	}
	defer resp.Body.Close()
	if req.Method == http.MethodGet && resp.StatusCode == http.StatusNotFound {
		return buildTask{}, nil
	}
	if resp.StatusCode != expected {
		return buildTask{}, fmt.Errorf("BuildKit %s returned HTTP %d", req.Method, resp.StatusCode)
	}
	const maxResponseBytes = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	var task buildTask
	if err != nil || len(data) > maxResponseBytes || json.Unmarshal(data, &task) != nil || !validTaskID.MatchString(task.ID) {
		return buildTask{}, errors.New("invalid BuildKit task response")
	}
	return task, nil
}
