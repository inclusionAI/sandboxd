// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/server"
	"github.com/sirupsen/logrus"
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

func TestConfigErrorPreservesLogs(t *testing.T) {
	if path := os.Getenv("SANDBOXD_TEST_ERROR_LOG"); path != "" {
		os.Args = []string{"sandboxd", "--root", filepath.Dir(path), "--log-file", path}
		main()
		return
	}

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.toml"), []byte(`[logging]
max_size_mb = 512
max_backups = 0
max_age_days = 0
compress = false
[plugin.runtime.runsc]
unknown_option = true
`), 0600))

	run := func(path string) string {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestConfigErrorPreservesLogs$")
		cmd.Env = append(os.Environ(), "SANDBOXD_TEST_ERROR_LOG="+path)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit, "%s", out)
		require.Equal(t, 1, exit.ExitCode(), "%s", out)
		return string(out)
	}

	// A sparse file at the default limit makes accidental rotation deterministic.
	path := filepath.Join(dir, "sandboxd.log")
	const size = 256 << 20
	require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	require.NoError(t, os.Truncate(path, size))
	before := make(map[string]string)
	now := time.Now().UTC()
	for i := 1; i <= 8; i++ {
		name := now.Add(-time.Duration(i) * time.Hour).Format("2006-01-02T15-04-05.000")
		backup := filepath.Join(dir, "sandboxd-"+name+".log")
		before[backup] = fmt.Sprintf("backup %d", i)
		require.NoError(t, os.WriteFile(backup, []byte(before[backup]), 0600))
	}

	run(path)
	files, err := filepath.Glob(filepath.Join(dir, "sandboxd-*"))
	require.NoError(t, err)
	require.Len(t, files, len(before))
	for backup, want := range before {
		got, err := os.ReadFile(backup)
		require.NoError(t, err)
		require.Equal(t, want, string(got))
	}
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	original, err := io.ReadAll(io.LimitReader(f, 8))
	require.NoError(t, err)
	require.Equal(t, "original", string(original))
	line, err := io.ReadAll(io.NewSectionReader(f, size, 4096))
	require.NoError(t, err)
	require.Contains(t, string(line), "unknown_option")

	// A directory cannot be opened for appending. Preserve the cause on stderr.
	badPath := filepath.Join(dir, "directory")
	require.NoError(t, os.Mkdir(badPath, 0700))
	require.Contains(t, run(badPath), "unknown_option")
}

func TestPanicLogAtRotationLimit(t *testing.T) {
	stack := bytes.Repeat([]byte("frame\n\t\""), 1<<17)
	require.Len(t, stack, 1<<20)
	for _, size := range []int{1, 2, 256} {
		t.Run(fmt.Sprintf("%dMiB", size), func(t *testing.T) {
			cfg := config.DefaultLoggingConfig()
			cfg.MaxSizeMB = size
			cfg.Compress = false
			path := filepath.Join(t.TempDir(), "sandboxd.log")
			writer := newLogWriter(path, cfg)
			defer writer.Close()
			logger := logrus.New()
			logger.SetOutput(writer)
			logPanic(logger, "panic-marker", stack, cfg.MaxSizeMB)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			require.True(t, bytes.Contains(data, []byte("panic: panic-marker")))
			require.True(t, bytes.Contains(data, []byte("stack: frame")))
			require.Equal(t, 2, bytes.Count(data, []byte("\n")))
			require.Equal(t, size < 4, bytes.Contains(data, []byte("[truncated]")))
		})
	}
}
