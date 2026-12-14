// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

// Package conversion submits best-effort Nydus conversions to buildctl-daemon.
package conversion

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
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
	RegistryAliases   map[string]string `toml:"registry_aliases" json:"registryAliases"`
	LeaseNamespace    string            `toml:"lease_namespace" json:"leaseNamespace"`
	Enabled           bool              `toml:"enabled" json:"enabled"`
	BuildkitEndpoint  string            `toml:"buildkit_endpoint" json:"buildkitEndpoint"`
	BuildkitTokenFile string            `toml:"buildkit_token_file" json:"buildkitTokenFile"`
}

type job struct {
	source string // Pinned OCI reference used in FROM.
	target string // Base tag, before buildctl-daemon adds NydusSuffix.
}

type recentTask struct {
	job      // original registry authority for retries
	id       string
	until    time.Time
	expires  time.Time
	failures int
	check    func(context.Context) (bool, error)
}

type buildTask struct {
	ID           string    `json:"id"`
	Status       string    `json:"status"`
	Image        string    `json:"image"`
	ImageType    string    `json:"image_type"`
	Target       string    `json:"target"`
	RoutedTarget string    `json:"routed_target"`
	Error        string    `json:"error"`
	CreatedAt    time.Time `json:"created_at"`
	FinishedAt   time.Time `json:"finished_at"`
}

var validTaskID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Queue owns a single background submitter. Its lifetime is independent of
// individual mount contexts. Registry probes remain the source of readiness.
type Queue struct {
	aliases        map[string]string
	gate           *leaseGate
	leaseNamespace string
	paused         *simplelru.LRU[string, time.Time]
	endpoint       string
	tokenFile      string
	client         *http.Client
	jobs           chan recentTask
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup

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
	aliases, err := registryAliases(cfg.RegistryAliases)
	if err != nil {
		return nil, err
	}
	recent, err := simplelru.NewLRU[job, recentTask](1024, nil)
	if err != nil {
		return nil, err
	}
	paused, err := simplelru.NewLRU[string, time.Time](256, nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	q := &Queue{
		leaseNamespace: cfg.LeaseNamespace,
		aliases:        aliases,
		paused:         paused,
		endpoint:       u.JoinPath("v1/builds").String(),
		tokenFile:      cfg.BuildkitTokenFile,
		client: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{IdleConnTimeout: 30 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		jobs:    make(chan recentTask, 64),
		ctx:     ctx,
		cancel:  cancel,
		pending: make(map[job]bool),
		recent:  recent,
	}
	q.wg.Go(q.run)
	return q, nil
}

// Enqueue never waits for the API, a Lease or queue capacity. The check
// runs in the worker on every submission, including delayed retries.
func (q *Queue) Enqueue(sourceDigestRef, targetTagRef string, check func(context.Context) (bool, error)) {
	if q == nil || q.ctx.Err() != nil || check == nil {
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
	j := job{source: source.Name(), target: target.Name()}
	q.mu.Lock()
	defer q.mu.Unlock()
	key := q.key(j)
	previous, _ := q.recent.Get(key)
	now := time.Now()
	if q.pending[key] || now.Before(previous.until) {
		return
	}
	if previous.check == nil || now.After(previous.expires) {
		previous = recentTask{id: previous.id, expires: now.Add(time.Hour)}
	}
	previous.check = check
	previous.job = j
	q.offer(key, previous)
}

// Caller holds mu. A saturated queue must never block a sandbox start.
func (q *Queue) offer(j job, state recentTask) {
	select {
	case q.jobs <- state:
		q.pending[j] = true
	default:
	}
}

// Keep timers and closures bounded by the task LRU. Never retain a caller's
// request context or spawn a goroutine per image during a service outage.
func (q *Queue) retryDue(now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, j := range q.recent.Keys() {
		if len(q.jobs) == cap(q.jobs) {
			return
		}
		state, _ := q.recent.Peek(j)
		if q.pending[j] || state.check == nil || now.Before(state.until) {
			continue
		}
		if now.After(state.expires) {
			state.check = nil
			q.recent.Add(j, state)
			continue
		}
		q.offer(j, state)
	}
}

const pushCooldown = 30 * time.Minute

var errPushDenied = errors.New("registry push denied, suspending conversion for repository")
var errBuildNotFound = errors.New("BuildKit GET returned HTTP 404")
var errOversizedTask = errors.New("invalid BuildKit task response: exceeds size limit")

func (q *Queue) run() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-q.ctx.Done():
			return
		case now := <-ticker.C:
			q.retryDue(now)
		case j := <-q.jobs:
			if q.ctx.Err() != nil {
				return
			}
			q.handle(j)
		}
	}
}

func (q *Queue) handle(j recentTask) {
	key := q.key(j.job)
	repo, _, _ := strings.Cut(key.source, "@")
	paused, _ := q.paused.Get(repo)
	if time.Now().Before(paused) {
		j.until = paused
		j.check = nil
	} else if err := q.process(&j); err != nil {
		if q.ctx.Err() == nil {
			logrus.WithError(err).Warnf("Nydus conversion failed for %s", j.target)
		}
		if errors.Is(err, errPushDenied) {
			q.paused.Add(repo, j.until)
			j.id = ""
			j.check = nil
		} else {
			j.until = time.Now().Add(retryDelay(j.failures))
			j.failures++
			if j.failures >= maxAttempts {
				j.check = nil
			}
		}
	}
	q.mu.Lock()
	delete(q.pending, key)
	q.recent.Add(key, j)
	q.mu.Unlock()
}

func (j *recentTask) wait(id string) {
	j.id = id
	j.until = time.Now().Add(90 * time.Second)
}

func (j *recentTask) done() {
	j.id = ""
	j.until = time.Now().Add(30 * time.Second)
	j.check = nil
}

func (j *recentTask) stillNeeded(parent context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	ok, err := j.check(ctx)
	if err != nil || ctx.Err() != nil {
		return false, errors.New("cannot verify registry state before conversion")
	}
	if !ok {
		j.done()
	}
	return ok, nil
}

// An async POST may already return a terminal snapshot. Handle that
// immediately, just as we do when polling an accepted build.
func (j *recentTask) observe(task buildTask) error {
	j.id = task.ID
	switch task.Status {
	case "queued", "running":
		j.wait(task.ID)
	case "succeeded":
		j.done()
	case "failed", "canceled":
		j.id = ""
		if until := task.pushBlockedUntil(); !until.IsZero() {
			j.until = until
			return errPushDenied
		}
		return errors.New("BuildKit task failed or canceled")
	default:
		return errors.New("unknown BuildKit task state")
	}
	return nil
}

// Never treat an unknown task state as an invitation to publish another
// image. Check a known task first, then reconcile the whole destination
// under its Lease. This also covers a lost POST response or a node restart.
func (q *Queue) process(j *recentTask) error {
	if j.id != "" {
		req, err := http.NewRequestWithContext(q.ctx, http.MethodGet, q.endpoint+"/"+j.id, nil)
		if err != nil {
			return err
		}
		task, err := q.requestTask(req, http.StatusOK)
		if errors.Is(err, errOversizedTask) {
			// The daemon includes the full exporter error in its JSON.
			// Keep the detail cap and require an exact match in the
			// bounded task list before changing a known task's state.
			task, err = q.lookupTasks(j.job, j.id)
		}
		if err != nil {
			return err
		}
		if task.ID != "" {
			if task.ID != j.id {
				return errors.New("BuildKit task ID mismatch")
			}
			return j.observe(task)
		}
		j.id = ""
	}
	// A temporarily unavailable API server or token must only affect the
	// background conversion worker, never initialization of the OCI path.
	if q.gate == nil && q.leaseNamespace != "" {
		gate, err := newLeaseGate(q.leaseNamespace)
		if err != nil {
			return err
		}
		q.gate = gate
	}
	// A herd of delayed workers for an old digest must not take turns
	// holding the new digest's Lease. Initial requests already probed the
	// Registry, so avoid a second round trip on every losing worker.
	if q.gate != nil && !j.until.IsZero() {
		if ok, err := j.stillNeeded(q.ctx); !ok {
			return err
		}
	}
	// Reserve enough of the 60-second Lease for the bounded POST even if
	// registry or API work returns late after cancellation.
	started := time.Now()
	key := q.key(j.job)
	lease, err := q.gate.claim(q.ctx, key.target)
	if err != nil {
		return err
	}
	if q.gate != nil && lease == nil {
		j.wait("")
		j.until = j.until.Add(rand.N(15 * time.Second))
		return nil
	}
	task, err := q.lookup(j.job)
	if err != nil {
		return err
	}
	switch task.Status {
	case "queued", "running":
		// A writer for a different digest blocks the tag, but its success
		// must not complete this conversion.
		if task.Target == jobStage(key) {
			j.wait(task.ID)
		} else {
			j.wait("")
		}
		return nil
	case "succeeded":
		if time.Since(task.FinishedAt) < time.Minute {
			j.wait("")
			return nil
		}
	case "failed", "canceled":
		if until := task.pushBlockedUntil(); !until.IsZero() {
			j.until = until
			return errPushDenied
		}
	}
	// Recheck under the claim even when a retry passed its preflight.
	ok, err := j.stillNeeded(q.ctx)
	if !ok {
		if q.gate != nil && err == nil {
			q.gate.expireUnused(q.ctx, lease)
		}
		return err
	}
	if q.gate != nil {
		delay, exhausted, err := q.gate.reserve(q.ctx, lease, jobStage(key), task)
		if err != nil {
			return err
		}
		if delay > 0 {
			j.until = time.Now().Add(delay)
			if exhausted {
				j.check = nil
			}
			return nil
		}
		if time.Since(started)+q.client.Timeout >= time.Duration(leaseSeconds)*time.Second {
			return errors.New("insufficient time remaining on conversion lease")
		}
	}
	task, err = q.submit(j.job)
	if err != nil {
		return err
	}
	logrus.Infof("Nydus conversion accepted for %s (task %s)", j.target, task.ID)
	// Older versions only returned an ID.
	task.Status = cmp.Or(task.Status, "queued")
	return j.observe(task)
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
	stage := jobStage(q.key(j))
	for key, value := range map[string]string{
		"image": j.target, "image_type": "nydus", "sync": "false", "mode": "default_mode",
		"target": stage, "retry": "0", "timeout_seconds": "1800",
	} {
		if err := form.WriteField(key, value); err != nil {
			return buildTask{}, err
		}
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
	if _, err := fmt.Fprintf(dockerfile, "FROM %s AS %s\nLABEL %s=%s\n", j.source, stage, SourceLabel, digest); err != nil {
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
	return q.requestTask(req, http.StatusAccepted)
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

// Every request reopens the projected token. Only a missing task detail
// can trigger reconciliation. A missing list must block submission.
func (q *Queue) send(req *http.Request, expected int) (io.ReadCloser, error) {
	token, err := readToken(q.tokenFile)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := q.client.Do(req)
	if err != nil {
		// Never log transport errors containing server-controlled text.
		return nil, errors.New("BuildKit request failed")
	}
	if resp.StatusCode == expected {
		return resp.Body, nil
	}
	resp.Body.Close()
	if req.Method == http.MethodGet && resp.StatusCode == http.StatusNotFound {
		return nil, errBuildNotFound
	}
	return nil, fmt.Errorf("BuildKit %s returned HTTP %d", req.Method, resp.StatusCode)
}

func (q *Queue) requestTask(req *http.Request, expected int) (buildTask, error) {
	body, err := q.send(req, expected)
	if err == errBuildNotFound {
		return buildTask{}, nil
	}
	if err != nil {
		return buildTask{}, err
	}
	defer body.Close()
	const maxResponseBytes = 64 << 10
	data, err := io.ReadAll(io.LimitReader(body, maxResponseBytes+1))
	if len(data) > maxResponseBytes {
		return buildTask{}, errOversizedTask
	}
	var task buildTask
	if err != nil || json.Unmarshal(data, &task) != nil || !validTaskID.MatchString(task.ID) {
		return buildTask{}, errors.New("invalid BuildKit task response")
	}
	return task, nil
}
