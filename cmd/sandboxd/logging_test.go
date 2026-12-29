// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/inclusionAI/sandboxd/internal/server"
	"github.com/stretchr/testify/require"
)

func TestLogRotationFromTOML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.toml")
	require.NoError(t, os.WriteFile(path, []byte(`[logging]
max_size_mb = 1
max_backups = 2
max_age_days = 7
compress = false
[plugin.runtime.runsc]
platform = "systrap"
`), 0600))
	cfg, err := server.LoadNodeConfig(dir, path)
	require.NoError(t, err)
	require.Equal(t, "systrap", cfg.RuntimeConfig.Runsc.Platform)

	logPath := filepath.Join(dir, "custom.log")
	writer := newLogWriter(logPath, cfg.Logging)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	require.Equal(t, 2, writer.MaxBackups)
	require.Equal(t, 7, writer.MaxAge)
	require.False(t, writer.Compress)

	// Exactly one MiB fits. The next write must start a new file.
	_, err = writer.Write(make([]byte, 1<<20))
	require.NoError(t, err)
	_, err = writer.Write([]byte("next"))
	require.NoError(t, err)
	current, err := os.ReadFile(logPath)
	require.NoError(t, err)
	require.Equal(t, "next", string(current))
	backups, err := filepath.Glob(filepath.Join(dir, "custom-*.log"))
	require.NoError(t, err)
	require.Len(t, backups, 1)
	info, err := os.Stat(backups[0])
	require.NoError(t, err)
	require.Equal(t, int64(1<<20), info.Size())
}
