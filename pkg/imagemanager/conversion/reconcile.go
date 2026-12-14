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
)

// buildctl-daemon exposes the Dockerfile target stage in its task list, even
// if the submitter lost the HTTP response. Bind it to this conversion recipe.
func jobStage(j job) string {
	sum := sha256.Sum256([]byte("nydus-rafs-v5\x00" + j.source + "\x00" + j.target))
	return fmt.Sprintf("akernel-%x", sum)
}

// lookup reconciles one destination against the daemon's retained tasks.
// A writer for an older digest still owns the same output tag. A finished
// task, however, is relevant only if its stage matches the exact source.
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
	const maxListBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	var tasks []buildTask
	if err != nil || len(data) > maxListBytes || json.Unmarshal(data, &tasks) != nil || tasks == nil {
		return buildTask{}, errors.New("invalid BuildKit task list")
	}
	stage := jobStage(j)
	var active, terminal buildTask
	for _, task := range tasks {
		destination := task.RoutedTarget
		if destination == "" {
			destination = task.Image
		}
		if !validTaskID.MatchString(task.ID) || destination == "" || task.ImageType == "" {
			return buildTask{}, errors.New("invalid BuildKit task list entry")
		}
		if (task.ImageType != "nydus" && task.ImageType != "both") || strings.TrimSuffix(destination, NydusSuffix) != j.target {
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
	if active.ID != "" {
		return active, nil
	}
	return terminal, nil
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
