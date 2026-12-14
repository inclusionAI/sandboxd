// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// buildctl-daemon exposes the Dockerfile target stage in its task list, even
// if the submitter lost the HTTP response. Bind it to this conversion recipe.
func jobStage(j job) string {
	sum := sha256.Sum256([]byte("nydus-rafs-v5\x00" + j.source + "\x00" + j.target))
	return fmt.Sprintf("akernel-%x", sum)
}

// The daemon returns one unpaginated array, which can exceed one
// MiB at its default retention of 2,000 tasks. Decode one entry at a time
// and require a complete bounded response before allowing any write.
const maxListBytes = 16 << 20

// lookup reconciles one destination against the daemon's retained tasks.
// A writer for an older digest still owns the same output tag. A finished
// task must match the recipe unless its repository rejected writes.
func (q *Queue) lookup(j job) (buildTask, error) {
	token, err := readToken(q.tokenFile)
	if err != nil {
		return buildTask{}, err
	}
	req, err := http.NewRequestWithContext(q.ctx, http.MethodGet, q.endpoint, nil)
	if err != nil {
		return buildTask{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := q.client.Do(req)
	if err != nil {
		return buildTask{}, errors.New("BuildKit task lookup failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return buildTask{}, fmt.Errorf("BuildKit task lookup returned HTTP %d", resp.StatusCode)
	}
	limited := &io.LimitedReader{R: resp.Body, N: maxListBytes + 1}
	decoder := json.NewDecoder(limited)
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return buildTask{}, errors.New("invalid BuildKit task list")
	}
	key := q.key(j)
	stage := jobStage(key)
	repo, _, _ := strings.Cut(key.source, "@")
	var active, terminal, denied buildTask
	for decoder.More() {
		var task buildTask
		if err := decoder.Decode(&task); err != nil {
			return buildTask{}, errors.New("invalid BuildKit task list entry")
		}
		destination := task.RoutedTarget
		if destination == "" {
			destination = task.Image
		}
		if !validTaskID.MatchString(task.ID) || destination == "" || task.ImageType == "" {
			return buildTask{}, errors.New("invalid BuildKit task list entry")
		}
		destination = q.canonical(destination)
		// A denied push on another tag is relevant to this repository too.
		// Check this before matching the target and conversion recipe.
		if repo != "" && strings.HasPrefix(destination, repo+":") && !task.pushBlockedUntil().IsZero() {
			if denied.ID == "" || task.FinishedAt.After(denied.FinishedAt) {
				denied = task
			}
		}
		if (task.ImageType != "nydus" && task.ImageType != "both") || strings.TrimSuffix(destination, NydusSuffix) != key.target {
			continue
		}
		switch task.Status {
		case "queued", "running":
			if active.ID == "" || task.CreatedAt.After(active.CreatedAt) {
				active = task
			}
		case "failed", "succeeded", "canceled":
			if task.Target != stage {
				continue
			}
			moreRecent := task.FinishedAt.After(terminal.FinishedAt)
			if task.FinishedAt.Equal(terminal.FinishedAt) {
				moreRecent = task.CreatedAt.After(terminal.CreatedAt)
			}
			if terminal.ID == "" || moreRecent {
				terminal = task
			}
		default:
			return buildTask{}, errors.New("unknown BuildKit task state")
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return buildTask{}, errors.New("invalid BuildKit task list")
	}
	if _, err := decoder.Token(); err != io.EOF || limited.N == 0 {
		return buildTask{}, errors.New("invalid or oversized BuildKit task list")
	}
	if active.ID != "" {
		return active, nil
	}
	if denied.ID != "" {
		return denied, nil
	}
	return terminal, nil
}

func (task buildTask) pushBlockedUntil() time.Time {
	if task.Status != "failed" && task.Status != "canceled" {
		return time.Time{}
	}
	now := time.Now()
	until := task.FinishedAt.Add(pushCooldown)
	if task.FinishedAt.IsZero() || task.FinishedAt.After(now) {
		until = now.Add(pushCooldown)
	}
	if until.After(now) && pushDenied(task.Error) {
		return until
	}
	return time.Time{}
}

var (
	pushContext   = regexp.MustCompile(`(^|[[:space:]:,"])push(ing)?($|[[:space:]:,"])`)
	registryWrite = regexp.MustCompile(`\b(put|patch|post) (request to )?https?://\S+/v2/\S+/(blobs/uploads|manifests)/`)
)

// The daemon reports the wrapped exporter error as plain text. Only treat
// explicit push authorization failures as a reason to pause writes.
func pushDenied(message string) bool {
	msg := strings.ToLower(message)
	if strings.Contains(msg, "pull access denied") || (!pushContext.MatchString(msg) && !registryWrite.MatchString(msg)) {
		return false
	}
	for _, s := range []string{
		"denied", "unauthorized", "unauthorised", "insufficient_scope", "insufficient scope",
		"forbidden", "authorization failed", "status code 401", "status code 403", "http 401", "http 403",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}
