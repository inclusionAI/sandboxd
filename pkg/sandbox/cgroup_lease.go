// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
)

const cgroupLeaseFile = "cgroup-lease.json"

type cgroupLeaseRecord struct {
	Version int
	cgroupmanager.PublishedLease
}

// PersistCgroupLease is called only by the Start/Restore owner of the reserved
// ID, before publishing metadata (including preliminary XPU metadata). Never
// mint a record from annotations or when updating an existing sandbox.
func (m *Manager) PersistCgroupLease(r OccupiedResource) error {
	path := r.Resources[config.ResourceNameCgroup]
	if path == "" && r.CgroupLease == (cgroupmanager.Lease{}) {
		return nil
	}
	if !config.IsValidSandboxID(r.ID) || r.ID != r.CgroupLease.OwnerID || r.CgroupLease.Serial == 0 || path == "" {
		return fmt.Errorf("invalid cgroup checkout for %s", r.ID)
	}
	record := cgroupLeaseRecord{Version: 1, PublishedLease: cgroupmanager.PublishedLease{Path: path, Lease: r.CgroupLease}}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	dir := filepath.Join(m.root, r.ID)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return util.AtomicWriteFile(filepath.Join(dir, cgroupLeaseFile), data, 0600)
}

func privateLease(dir, id string) (cgroupLeaseRecord, error) {
	var record cgroupLeaseRecord
	file := filepath.Join(dir, cgroupLeaseFile)
	st, err := os.Lstat(file)
	if err != nil {
		return record, err
	}
	if !st.Mode().IsRegular() {
		return record, fmt.Errorf("invalid private cgroup record for %s", id)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return record, err
	}
	if record.Version != 1 || record.OwnerID != id || record.Serial == 0 || record.Serial == ^uint64(0) || !filepath.IsAbs(record.Path) || filepath.Clean(record.Path) != record.Path {
		return record, fmt.Errorf("cgroup lease record disagrees with bundle for %s", id)
	}
	return record, nil
}

func readCgroupLease(dir, id string, labels map[string]string, linuxPath string) (cgroupmanager.Lease, error) {
	record, err := privateLease(dir, id)
	if errors.Is(err, os.ErrNotExist) {
		return cgroupmanager.Lease{OwnerID: id}, nil
	}
	if err != nil {
		return cgroupmanager.Lease{}, err
	}
	// runc places its tasks in the "runc" leaf of the leased parent.
	if record.Path != labels[config.ResourceAnnotationKeyPrefix+config.ResourceNameCgroup] ||
		strconv.FormatUint(record.Serial, 10) != labels[CgroupLeaseLabel] ||
		(linuxPath != "" && linuxPath != record.Path && linuxPath != filepath.Join(record.Path, "runc")) {
		return cgroupmanager.Lease{}, fmt.Errorf("cgroup lease record disagrees with bundle for %s", id)
	}
	return record.Lease, nil
}
