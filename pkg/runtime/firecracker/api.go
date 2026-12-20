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

package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

type firecrackerAPI struct {
	socket string
	client *http.Client
}

func newFirecrackerAPI(socket string) *firecrackerAPI {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dialer := net.Dialer{}
			return dialer.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}
	return &firecrackerAPI{
		socket: socket,
		client: &http.Client{
			Transport: transport,
		},
	}
}

func (api *firecrackerAPI) waitReady(ctx context.Context) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		connection, err := net.DialTimeout("unix", api.socket, 50*time.Millisecond)
		if err == nil {
			connection.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for Firecracker API socket %s: %w", api.socket, context.Cause(ctx))
		case <-ticker.C:
		}
	}
}

func (api *firecrackerAPI) put(ctx context.Context, path string, value any) error {
	return api.request(ctx, http.MethodPut, path, value)
}

func (api *firecrackerAPI) patch(ctx context.Context, path string, value any) error {
	return api.request(ctx, http.MethodPatch, path, value)
}

func (api *firecrackerAPI) request(
	ctx context.Context,
	method,
	path string,
	value any,
) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(
		ctx,
		method,
		"http://localhost"+path,
		bytes.NewReader(payload),
	)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := api.client.Do(request)
	if err != nil {
		return fmt.Errorf("Firecracker %s %s: %w", method, path, err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusBadRequest {
		_, _ = io.Copy(io.Discard, response.Body)
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	return fmt.Errorf(
		"Firecracker %s %s returned %s: %s",
		method,
		path,
		response.Status,
		bytes.TrimSpace(body),
	)
}

func (api *firecrackerAPI) pause(ctx context.Context) error {
	return api.patch(ctx, "/vm", map[string]string{"state": "Paused"})
}

func (api *firecrackerAPI) resume(ctx context.Context) error {
	return api.patch(ctx, "/vm", map[string]string{"state": "Resumed"})
}

func (api *firecrackerAPI) createSnapshot(
	ctx context.Context,
	statePath,
	memoryPath,
	fsStatePath,
	snapshotType string,
) error {
	err := api.createSnapshotNative(ctx, statePath, memoryPath, fsStatePath, snapshotType)
	return errors.Join(err, ctx.Err())
}

// createSnapshotNative reports the VMM result independently of cancellation
// after dispatch. A successful Diff has already reset the dirty bitmap.
func (api *firecrackerAPI) createSnapshotNative(ctx context.Context, statePath, memoryPath, fsStatePath, snapshotType string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	body := map[string]any{
		"snapshot_type": snapshotType,
		"snapshot_path": statePath,
		"mem_file_path": memoryPath,
		"deferred_sync": true,
	}
	if fsStatePath != "" {
		body["fs_state_path"] = fsStatePath
	}
	// Checkpoint artifacts deliberately remain in the host page cache. The
	// caller accepts that success does not imply immediate power-loss
	// durability; avoiding a forced writeback keeps the pause path short.
	// Closing the HTTP request cannot interrupt the VMM's memory-file write.
	// Keep the native request and its caller-owned cgroup/operation leases until
	// the VMM replies. The RPC waiter may already have returned cancellation;
	// the capture worker still owns cleanup and must not move the writer back
	// into the sandbox's normal memory limit while that write is in progress.
	return api.put(context.WithoutCancel(ctx), "/snapshot/create", body)
}

// Keep admission and the wire request on the same backend selection.
const privateFileBackend = "File"

func snapshotMemoryBackend(virtioFS bool) string {
	if virtioFS {
		return "SharedFile"
	}
	return privateFileBackend
}

func (api *firecrackerAPI) loadSnapshot(
	ctx context.Context,
	statePath,
	memoryPath,
	liveMemoryPath,
	tapName,
	vsockPath,
	virtioFSSocketPath,
	virtioFSStatePath string,
) error {
	return api.loadSnapshotRunning(ctx, statePath, memoryPath, liveMemoryPath, tapName, vsockPath, virtioFSSocketPath, virtioFSStatePath, true)
}
func (api *firecrackerAPI) loadSnapshotRunning(ctx context.Context, statePath, memoryPath, liveMemoryPath, tapName, vsockPath, virtioFSSocketPath, virtioFSStatePath string, resume bool) error {
	backend := map[string]string{
		"backend_type": snapshotMemoryBackend(virtioFSSocketPath != ""),
		"backend_path": memoryPath,
	}
	if virtioFSSocketPath != "" {
		backend["backend_path"] = liveMemoryPath
		backend["source_path"] = memoryPath
	}
	body := map[string]any{
		"snapshot_path":     statePath,
		"mem_backend":       backend,
		"track_dirty_pages": true,
		"resume_vm":         resume,
		"network_overrides": []map[string]string{{
			"iface_id":      "eth0",
			"host_dev_name": tapName,
		}},
		"vsock_override": map[string]string{
			"uds_path": vsockPath,
		},
	}
	if virtioFSSocketPath != "" {
		body["fs_override"] = map[string]string{
			"fs_id":       "root",
			"socket_path": virtioFSSocketPath,
			"state_path":  virtioFSStatePath,
		}
	}
	return api.put(ctx, "/snapshot/load", body)
}

func firecrackerDrivePath(id string) string {
	return "/drives/" + url.PathEscape(id)
}

func configureFirecrackerVM(
	ctx context.Context,
	api *firecrackerAPI,
	kernelPath,
	initrdPath,
	kernelArgs string,
	vcpus,
	memoryMiB uint32,
	tapName,
	guestMAC,
	vsockPath string,
	virtioFSSocketPath string,
	drives []firecrackerDrive,
) error {
	if err := api.put(ctx, "/boot-source", map[string]any{
		"kernel_image_path": kernelPath,
		"initrd_path":       initrdPath,
		"boot_args":         kernelArgs,
	}); err != nil {
		return err
	}
	if err := api.put(ctx, "/machine-config", map[string]any{
		"vcpu_count":        vcpus,
		"mem_size_mib":      memoryMiB,
		"smt":               false,
		"track_dirty_pages": true,
	}); err != nil {
		return err
	}
	if virtioFSSocketPath != "" {
		if err := api.put(ctx, "/fs/root", map[string]any{
			"fs_id":       "root",
			"socket_path": virtioFSSocketPath,
			"tag":         firecrackerVirtioFSTag,
		}); err != nil {
			return err
		}
	}
	for _, drive := range drives {
		if drive.Pmem {
			if err := api.put(ctx, "/pmem/rootfs", map[string]any{"id": "rootfs", "path_on_host": daxFDPath, "read_only": true}); err != nil {
				return fmt.Errorf("%w: %v", errDAXUnavailable, err)
			}
			continue
		}
		payload := map[string]any{
			"drive_id":       drive.ID,
			"path_on_host":   drive.Path,
			"is_root_device": false,
			"is_read_only":   drive.ReadOnly,
		}
		if drive.IOEngine != "" {
			payload["io_engine"] = drive.IOEngine
		}
		if drive.CacheType != "" {
			payload["cache_type"] = drive.CacheType
		}
		if err := api.put(ctx, firecrackerDrivePath(drive.ID), payload); err != nil {
			return err
		}
	}
	if err := api.put(ctx, "/network-interfaces/eth0", map[string]any{
		"iface_id":      "eth0",
		"host_dev_name": tapName,
		"guest_mac":     guestMAC,
	}); err != nil {
		return err
	}
	if err := api.put(ctx, "/vsock", map[string]any{
		"guest_cid": 3,
		"uds_path":  vsockPath,
	}); err != nil {
		return err
	}
	return api.put(ctx, "/actions", map[string]any{
		"action_type": "InstanceStart",
	})
}

func removeFirecrackerSocket(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
