// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"testing"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/stretchr/testify/require"
)

func TestInvalidLogRotation(t *testing.T) {
	for _, tc := range []struct {
		input string
		field string
	}{
		{"max_size_mb = 0", "max_size_mb"},
		{"max_size_mb = -1", "max_size_mb"},
		{"max_size_mb = 8796093022208", "max_size_mb"},
		{"max_backups = -1", "max_backups"},
		{"max_age_days = -1", "max_age_days"},
		{"max_age_days = 106752", "max_age_days"},
		{"max_size_mb = 1.5", ""},
		{"compress = 'false'", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			var cfg config.Config
			err := decodeNodeConfig([]byte("[logging]\n"+tc.input), &cfg)
			require.Error(t, err)
			if tc.field != "" {
				require.ErrorContains(t, err, "logging."+tc.field)
			}
		})
	}
}

func TestLogRotationDefaults(t *testing.T) {
	defaults := config.LoggingConfig{MaxSizeMB: 256, MaxBackups: 5, MaxAgeDays: 30, Compress: true}
	require.Equal(t, defaults, config.DefaultConfig().Logging)
	for _, tc := range []struct {
		name  string
		input string
		want  config.LoggingConfig
	}{
		{"legacy", "[plugin.runtime]", defaults},
		{"empty", "[logging]", defaults},
		{"size only", "[logging]\nmax_size_mb = 16", config.LoggingConfig{MaxSizeMB: 16, MaxBackups: 5, MaxAgeDays: 30, Compress: true}},
		{"explicit zero and false", "[logging]\nmax_backups = 0\nmax_age_days = 0\ncompress = false", config.LoggingConfig{MaxSizeMB: 256}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg config.Config
			require.NoError(t, decodeNodeConfig([]byte(tc.input), &cfg))
			require.Equal(t, tc.want, cfg.Logging)
		})
	}
}
