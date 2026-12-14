// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
)

func TestNydusSelectionAndPublication(t *testing.T) {
	reg := httptest.NewServer(registry.New())
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")
	tag, err := name.NewTag(host+"/team/app:v1", name.Insecure)
	require.NoError(t, err)
	target := tag.Context().Tag(tag.TagStr() + conversion.NydusSuffix)
	client, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
	require.NoError(t, err)
	w, err := NewHttpWorker(&HttpWorkerConfig{
		NydusClient: nydus.NewRegistryClientFromShared(client), NydusSuffix: conversion.NydusSuffix,
	})
	require.NoError(t, err)
	defer w.Close()

	publish := func(tag name.Tag, img v1.Image) string {
		t.Helper()
		require.NoError(t, remote.Write(tag, img))
		digest, err := img.Digest()
		require.NoError(t, err)
		return tag.Context().Digest(digest.String()).Name()
	}
	check := func(source, selected, fallback string, convert bool) {
		t.Helper()
		result, err := w.resolveTag(t.Context(), tag)
		require.NoError(t, err)
		require.Equal(t, selected, result.plan.ImageURL)
		require.Equal(t, fallback, result.plan.FallbackOCI)
		require.Equal(t, convert, result.convert)
		allowed, err := conversionStillNeeded(t.Context(), w.nydusClient, tag, source)
		require.NoError(t, err)
		require.Equal(t, convert, allowed)
	}

	original := publish(tag, empty.Image)
	check(original, original, "", true)
	publish(target, empty.Image)
	check(original, original, "", false) // Never replace another OCI tag.
	_, digest, _ := strings.Cut(original, "@")
	derived, err := mutate.Config(empty.Image, v1.Config{Labels: map[string]string{conversion.SourceLabel: digest}})
	require.NoError(t, err)
	derived, err = mutate.Append(derived, mutate.Addendum{
		Layer:       static.NewLayer([]byte("bootstrap"), types.OCILayer),
		Annotations: map[string]string{nydus.LayerAnnotationNydusBootstrap: "true"},
	})
	require.NoError(t, err)
	check(original, publish(target, derived), original, false)

	updated, err := mutate.Config(empty.Image, v1.Config{Env: []string{"VERSION=2"}})
	require.NoError(t, err)
	current := publish(tag, updated)
	check(current, current, "", true)
	allowed, err := conversionStillNeeded(t.Context(), w.nydusClient, tag, original)
	require.NoError(t, err)
	require.False(t, allowed, "a delayed task cannot publish the old version")
}
