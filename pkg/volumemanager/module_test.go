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

package volumemanager

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/inclusionAI/sandboxd/pkg/loopdevice"
	"github.com/sirupsen/logrus"
)

func TestModuleStartUsesOrdinaryDirectoryWithoutSize(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "filestore")
	m := NewModule(dir, "", false, 1)
	m.ensureMount = func(string, string, bool, *loopdevice.Manager) (*loopdevice.Device, error) {
		t.Fatal("bounded mount called without size")
		return nil, nil
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if !m.Healthy() {
		t.Fatal("module is unhealthy")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("filestore stat = (%v, %v)", info, err)
	}
	if err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("ordinary filestore was removed: %v", err)
	}
}

func TestModuleStartFailsWhenConfiguredMountFails(t *testing.T) {
	m := NewModule(filepath.Join(t.TempDir(), "filestore"), "1G", false, 1)
	m.ensureMount = func(string, string, bool, *loopdevice.Manager) (*loopdevice.Device, error) {
		return nil, errors.New("loop unavailable")
	}
	if err := m.Start(); err == nil {
		t.Fatal("Start succeeded")
	}
	if m.Healthy() {
		t.Fatal("module is healthy after failed start")
	}
}

func TestModuleStartUsesExt4ByDefault(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "filestore")
	m := NewModule(dir, "1G", false, 1)
	m.ensureMount = func(gotDir, gotSize string, gotXFS bool, _ *loopdevice.Manager) (*loopdevice.Device, error) {
		if gotDir != dir || gotSize != "1G" || gotXFS {
			t.Fatalf("ensureMount(%q, %q, %t)", gotDir, gotSize, gotXFS)
		}
		return nil, nil
	}
	m.cleanupMount = func(string, bool, *loopdevice.Device) error { return nil }
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if !m.Healthy() {
		t.Fatal("module is unhealthy")
	}
}

func TestModuleStartUsesXFSWhenEnabled(t *testing.T) {
	m := NewModule(filepath.Join(t.TempDir(), "filestore"), "1G", true, 1)
	m.ensureMount = func(_ string, _ string, gotXFS bool, _ *loopdevice.Manager) (*loopdevice.Device, error) {
		if !gotXFS {
			t.Fatal("XFS was not enabled")
		}
		return nil, nil
	}
	m.cleanupMount = func(string, bool, *loopdevice.Device) error { return nil }
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if !m.Healthy() {
		t.Fatal("module is unhealthy")
	}
}

func TestModuleStartWarnsWhenBoundedFilestoreBelowMinimumUsableSpace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "filestore")
	m := NewModule(dir, "64M", false, 1)
	m.ensureMount = func(string, string, bool, *loopdevice.Manager) (*loopdevice.Device, error) {
		return nil, nil
	}
	m.cleanupMount = func(string, bool, *loopdevice.Device) error { return nil }
	m.statfs = func(_ string, out *syscall.Statfs_t) error {
		out.Bsize = 4096
		out.Blocks = (60 << 20) / 4096
		out.Bavail = (51 << 20) / 4096
		return nil
	}

	var buf bytes.Buffer
	origOut := logrus.StandardLogger().Out
	origLevel := logrus.GetLevel()
	logrus.SetOutput(&buf)
	logrus.SetLevel(logrus.WarnLevel)
	defer func() {
		logrus.SetOutput(origOut)
		logrus.SetLevel(origLevel)
	}()

	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if !m.Healthy() {
		t.Fatal("module is unhealthy")
	}
	logOutput := buf.String()
	if !strings.Contains(logOutput, "below minimum") || !strings.Contains(logOutput, "filestore_dir_size") {
		t.Fatalf("expected undersized bounded filestore warning, got %q", logOutput)
	}
}

func TestEphemeralStorageCapacity(t *testing.T) {
	m := NewModule(t.TempDir(), "", false, 1)
	capacity, allocatable, err := m.EphemeralStorageCapacity()
	if err != nil {
		t.Fatal(err)
	}
	if capacity == 0 || allocatable == 0 || allocatable > capacity {
		t.Fatalf("capacity=%d allocatable=%d", capacity, allocatable)
	}
}

func TestEphemeralStorageCapacityRequiresFilestore(t *testing.T) {
	m := NewModule("", "", false, 1)
	if _, _, err := m.EphemeralStorageCapacity(); err == nil {
		t.Fatal("expected unconfigured filestore error")
	}
}

func TestEphemeralStorageStatsMinimumPhysicalFreeSpaceBeforeOvercommit(t *testing.T) {
	const (
		blockSize        = uint64(4096)
		physicalCapacity = uint64(8 << 30)
	)
	for _, tc := range []struct {
		name           string
		ratio          float64
		physicalFree   uint64
		wantLogicalCap uint64
		wantLogicalAvl uint64
		wantMinimum    bool
	}{
		{
			name:           "zero physical free at 1x",
			ratio:          1,
			physicalFree:   0,
			wantLogicalCap: physicalCapacity,
			wantLogicalAvl: 0,
			wantMinimum:    false,
		},
		{
			name:           "1 MiB physical free at 1x blocks before formatting",
			ratio:          1,
			physicalFree:   1 << 20,
			wantLogicalCap: physicalCapacity,
			wantLogicalAvl: 1 << 20,
			wantMinimum:    false,
		},
		{
			name:           "below threshold with 4x overcommit still fails physical check",
			ratio:          4,
			physicalFree:   20 << 20,
			wantLogicalCap: 4 * physicalCapacity,
			wantLogicalAvl: 80 << 20,
			wantMinimum:    false,
		},
		{
			name:           "one block below threshold fails",
			ratio:          2,
			physicalFree:   MinEphemeralStoragePhysicalFreeBytes - blockSize,
			wantLogicalCap: 2 * physicalCapacity,
			wantLogicalAvl: 2 * (MinEphemeralStoragePhysicalFreeBytes - blockSize),
			wantMinimum:    false,
		},
		{
			name:           "exact 64 MiB threshold passes at 1x",
			ratio:          1,
			physicalFree:   MinEphemeralStoragePhysicalFreeBytes,
			wantLogicalCap: physicalCapacity,
			wantLogicalAvl: MinEphemeralStoragePhysicalFreeBytes,
			wantMinimum:    true,
		},
		{
			name:           "exact 64 MiB threshold passes at 4x and keeps logical capacity",
			ratio:          4,
			physicalFree:   MinEphemeralStoragePhysicalFreeBytes,
			wantLogicalCap: 4 * physicalCapacity,
			wantLogicalAvl: 4 * MinEphemeralStoragePhysicalFreeBytes,
			wantMinimum:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewModule("/fake/filestore", "", false, tc.ratio)
			m.statfs = func(_ string, out *syscall.Statfs_t) error {
				out.Bsize = int64(blockSize)
				out.Blocks = physicalCapacity / blockSize
				out.Bavail = tc.physicalFree / blockSize
				return nil
			}
			stats, err := m.EphemeralStorageStats()
			if err != nil {
				t.Fatalf("EphemeralStorageStats() error = %v", err)
			}
			if stats.LogicalCapacityBytes != tc.wantLogicalCap {
				t.Fatalf("LogicalCapacityBytes = %d, want %d", stats.LogicalCapacityBytes, tc.wantLogicalCap)
			}
			if stats.LogicalAvailableBytes != tc.wantLogicalAvl {
				t.Fatalf("LogicalAvailableBytes = %d, want %d", stats.LogicalAvailableBytes, tc.wantLogicalAvl)
			}
			if stats.PhysicalAvailableBytes != tc.physicalFree {
				t.Fatalf("PhysicalAvailableBytes = %d, want %d", stats.PhysicalAvailableBytes, tc.physicalFree)
			}
			if got := stats.HasMinimumFreeSpace(); got != tc.wantMinimum {
				t.Fatalf("HasMinimumFreeSpace() = %t, want %t (physical=%d logical=%d min=%d)",
					got, tc.wantMinimum, stats.PhysicalAvailableBytes, stats.LogicalAvailableBytes, MinEphemeralStoragePhysicalFreeBytes)
			}
			logicalCap, logicalAvl, err := m.EphemeralStorageCapacity()
			if err != nil {
				t.Fatalf("EphemeralStorageCapacity() error = %v", err)
			}
			if logicalCap != tc.wantLogicalCap || logicalAvl != tc.wantLogicalAvl {
				t.Fatalf("EphemeralStorageCapacity() = (%d, %d), want (%d, %d)",
					logicalCap, logicalAvl, tc.wantLogicalCap, tc.wantLogicalAvl)
			}
		})
	}
}

func TestScaleStorageBytes(t *testing.T) {
	maxUint64 := ^uint64(0)
	for _, test := range []struct {
		name          string
		physicalBytes uint64
		ratio         float64
		want          uint64
		wantErr       bool
	}{
		{name: "identity", physicalBytes: maxUint64, ratio: 1, want: maxUint64},
		{name: "integer", physicalBytes: 300, ratio: 2, want: 600},
		{name: "fractional floors", physicalBytes: 3, ratio: 1.5, want: 4},
		{name: "invalid ratio", physicalBytes: 300, ratio: 0.5, wantErr: true},
		{
			name:          "overflow",
			physicalBytes: maxUint64,
			ratio:         math.Nextafter(1, 2),
			wantErr:       true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := scaleStorageBytes(test.physicalBytes, test.ratio)
			if (err != nil) != test.wantErr {
				t.Fatalf("scaleStorageBytes(%d, %g) error = %v", test.physicalBytes, test.ratio, err)
			}
			if err == nil && got != test.want {
				t.Fatalf("scaleStorageBytes(%d, %g) = %d, want %d", test.physicalBytes, test.ratio, got, test.want)
			}
		})
	}
}
