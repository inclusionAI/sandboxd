// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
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
	require.NoError(t, w.RegisterDinD(t.Context(), "owner", chain, source, "example.org/team/app:v1", false))
	base := digest.FromString("base").String()
	require.NoError(t, w.RegisterDinD(t.Context(), "owner", base, source, "example.org/team/app:base", false))
	bindErr := errors.New("bind failed")
	require.ErrorIs(t, w.PrepareDinD(context.Background(), "owner", chain, false, func(string) error { return bindErr }), bindErr)
	// The bind succeeded but the final database write failed.
	err = w.PrepareDinD(t.Context(), "owner", chain, false, func(ref string) error {
		require.Equal(t, source, ref)
		return store.Close()
	})
	require.Error(t, err)
	w.mountStore, err = OpenMountStore(path)
	require.NoError(t, err)
	defer w.mountStore.Close()
	pending, err := w.DinDMounts("owner")
	require.NoError(t, err)
	require.Equal(t, DinDMount{Source: source, Backend: source, Tag: "example.org/team/app:v1", Pending: true}, pending[chain])
	calls := 0
	for range 2 {
		require.NoError(t, w.PrepareDinD(t.Context(), "owner", chain, false, func(ref string) error {
			calls++
			require.Equal(t, source, ref)
			return nil
		}))
	}
	require.Equal(t, 1, calls)
	mounts, err := w.DinDMounts("owner")
	require.NoError(t, err)
	require.Equal(t, map[string]DinDMount{chain: {Source: source, Backend: source}}, mounts)
	// A locally pulled prefix can have a source without a mount.
	saved, err := w.DinDImages("owner", true)
	require.NoError(t, err)
	require.Equal(t, DinDMount{Source: source, Tag: "example.org/team/app:base"}, saved[base])
	require.NoError(t, w.RestoreDinD("copy", base, saved[base]))
	restored, err := w.DinDImages("copy", true)
	require.NoError(t, err)
	require.Equal(t, saved[base], restored[base])
	require.NoError(t, w.DropDinD("owner"))
	mounts, err = w.DinDMounts("owner")
	require.NoError(t, err)
	require.Empty(t, mounts)
}

func TestRestoreDinDUsesSavedDigest(t *testing.T) {
	store, err := OpenMountStore(filepath.Join(t.TempDir(), "mount.db"))
	require.NoError(t, err)
	defer store.Close()
	w := &HttpWorker{mountStore: store}
	chain := digest.FromString("root").String()
	const repo = "example.org/team/app@"
	image := DinDMount{Source: repo + digest.FromString("oci").String(), Backend: repo + digest.FromString("nydus").String()}
	require.Error(t, w.RestoreDinD("copy", "../bad", image))
	require.NoError(t, w.RestoreDinD("copy", chain, image))
	var bound string
	require.NoError(t, w.PrepareDinD(t.Context(), "copy", chain, true, func(ref string) error { bound = ref; return nil }))
	require.Equal(t, image.Backend, bound)
	images, err := w.DinDMounts("copy")
	require.NoError(t, err)
	require.Equal(t, image, images[chain])
	image.Backend = "example.org/team/app:latest"
	require.Error(t, w.RestoreDinD("other", chain, image))
	require.Error(t, w.RestoreDinD("other", chain, DinDMount{Source: image.Source, Tag: "example.org/other/app:v1"}))
}

func TestDinDProbeFailure(t *testing.T) {
	const manifest = `{"schemaVersion":2,"layers":[]}`
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/deleted") {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"deleted"}]}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, conversion.NydusSuffix) {
			cancel()
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		io.WriteString(w, manifest)
	}))
	defer registry.Close()
	store, err := OpenMountStore(filepath.Join(t.TempDir(), "mount.db"))
	require.NoError(t, err)
	defer store.Close()
	client, err := imageregistry.NewClient("")
	require.NoError(t, err)
	w := &HttpWorker{mountStore: store, nydusClient: nydus.NewRegistryClientFromShared(client), nydusSuffix: conversion.NydusSuffix}
	repo := registry.Listener.Addr().String() + "/team/app"
	source := repo + "@" + digest.FromString(manifest).String()
	chain := digest.FromString("root").String()
	for _, tag := range []string{":deleted", ":moved"} {
		saved := DinDMount{Source: repo + "@" + digest.FromString("previous").String(), Tag: repo + tag}
		require.NoError(t, w.RestoreDinD(tag, chain, saved))
		require.NoError(t, w.PrepareDinD(t.Context(), tag, chain, false, func(ref string) error {
			require.Equal(t, saved.Source, ref)
			return nil
		}))
	}
	require.NoError(t, w.RegisterDinD(t.Context(), "owner", chain, source, repo+":v1", false))
	var bound string
	bind := func(ref string) error { bound = ref; return nil }
	require.ErrorIs(t, w.PrepareDinD(ctx, "owner", chain, true, bind), context.Canceled)
	require.Error(t, w.PrepareDinD(t.Context(), "owner", chain, false, bind))
	require.Empty(t, bound)
	mounts, err := w.DinDMounts("owner")
	require.NoError(t, err)
	require.Empty(t, mounts)
	require.NoError(t, w.PrepareDinD(t.Context(), "owner", chain, true, bind))
	require.Equal(t, source, bound)
}
