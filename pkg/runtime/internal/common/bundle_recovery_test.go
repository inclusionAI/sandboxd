// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBundleRecoveryRetriesOnlyInconclusiveEntries(t *testing.T) {
	root := filepath.Join(t.TempDir(), "bundles")
	require.NoError(t, os.WriteFile(root, nil, 0600))
	var discovery BundleRecovery
	calls := make(map[string]int)
	observe := func(id string) error {
		calls[id]++
		if id == "retry" && calls[id] == 1 {
			return syscall.EIO
		}
		return nil
	}
	_, err := discovery.Retry(t.Context(), root, observe)
	require.ErrorIs(t, err, syscall.ENOTDIR)
	require.NoError(t, os.Remove(root))
	for _, id := range []string{"healthy", "retry"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, id), 0700))
	}
	rows, err := discovery.Retry(t.Context(), root, observe)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "retry", rows[0].ID)
	require.ErrorIs(t, rows[0].ObservationError, syscall.EIO)
	rows, err = discovery.Retry(t.Context(), root, observe)
	require.NoError(t, err)
	require.Empty(t, rows)
	require.Equal(t, map[string]int{"healthy": 1, "retry": 2}, calls)
}

func TestRuntimeMarkerDistinguishesMissingAndIncomplete(t *testing.T) {
	bundle := t.TempDir()
	owner, err := ReadSandboxRuntimeMarker(bundle)
	require.NoError(t, err)
	require.Empty(t, owner)
	for _, contents := range []string{"{}", "null", "{", `{"runtime":""}`} {
		require.NoError(t, os.WriteFile(filepath.Join(bundle, "runtime.json"), []byte(contents), 0600))
		_, err = ReadSandboxRuntimeMarker(bundle)
		require.ErrorContains(t, err, "runtime.json")
	}
}
