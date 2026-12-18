// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"
)

func TestDinDMountLifetime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mount.db")
	store, err := OpenMountStore(path)
	require.NoError(t, err)
	w := &HttpWorker{mountStore: store}
	chain := digest.FromString("root").String()
	source := "example.org/team/app@" + digest.FromString("manifest").String()
	require.NoError(t, w.RegisterDinD(t.Context(), "owner", chain, source, ""))
	require.NoError(t, w.RegisterDinD(t.Context(), "owner", digest.FromString("unused").String(), source, ""))
	bindErr := errors.New("bind failed")
	require.ErrorIs(t, w.PrepareDinD(context.Background(), "owner", chain, func(string) error { return bindErr }), bindErr)
	// The bind succeeded but the final database write failed.
	err = w.PrepareDinD(t.Context(), "owner", chain, func(ref string) error {
		require.Equal(t, source, ref)
		return store.Close()
	})
	require.Error(t, err)
	w.mountStore, err = OpenMountStore(path)
	require.NoError(t, err)
	defer w.mountStore.Close()
	pending, err := w.DinDMounts("owner")
	require.NoError(t, err)
	require.Equal(t, DinDMount{Backend: source, Pending: true}, pending[chain])
	calls := 0
	for range 2 {
		require.NoError(t, w.PrepareDinD(t.Context(), "owner", chain, func(ref string) error {
			calls++
			require.Equal(t, source, ref)
			return nil
		}))
	}
	require.Equal(t, 1, calls)
	mounts, err := w.DinDMounts("owner")
	require.NoError(t, err)
	require.Equal(t, map[string]DinDMount{chain: {Backend: source}}, mounts)
	require.NoError(t, w.DropDinD("owner"))
	mounts, err = w.DinDMounts("owner")
	require.NoError(t, err)
	require.Empty(t, mounts)
}
