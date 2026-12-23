// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/opencontainers/go-digest"
	"github.com/sirupsen/logrus"

	"github.com/inclusionAI/sandboxd/config"
)

func (h *sandboxService) dindAddress() string {
	return net.JoinHostPort(h.interfaceMgr.BridgeIp.String(), "15272")
}

func (h *sandboxService) trustedLocalEndpoints() []string {
	if h.config.SelectiveEgressPort != 0 && h.config.HasGuestPulls() {
		return append(slices.Clone(h.config.TrustedLocalEndpoints), h.dindAddress())
	}
	return h.config.TrustedLocalEndpoints
}

func (h *sandboxService) startGuestPull() error {
	if !h.config.HasGuestPulls() {
		return nil
	}
	if h.interfaceMgr == nil || h.interfaceMgr.BridgeIp.To4() == nil {
		return errors.New("DinD requires the sandbox bridge")
	}
	listener, err := net.Listen("tcp4", h.dindAddress())
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /snapshot/prepare", h.guestPull)
	mux.HandleFunc("GET /v2/", h.guestPull)
	ctx, cancel := context.WithCancel(context.Background())
	var active sync.RWMutex
	server := &http.Server{
		BaseContext: func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			active.RLock()
			defer active.RUnlock()
			if ctx.Err() != nil {
				http.Error(w, "guest pull server closing", http.StatusServiceUnavailable)
				return
			}
			mux.ServeHTTP(w, r)
		}),
		ReadTimeout:    10 * time.Second,
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: 8192,
	}
	h.stopGuestPull = func() {
		cancel()
		grace, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := server.Shutdown(grace); err != nil {
			_ = server.Close()
			// Closing sockets unblocks writes, but mount rollback can still be running.
			active.Lock()
			active.Unlock()
		}
	}
	go func() {
		if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			logrus.WithError(err).Error("guest pull server")
		}
	}()
	return nil
}

func (h *sandboxService) pullProfile(token string) (string, config.ManagedRuntimeProfile, bool) {
	id, _, _ := strings.Cut(token, ".")
	record, err := h.managedRecordForCollection(id)
	if err != nil || record.LifecycleVersion != managedLifecycleVersion {
		return "", config.ManagedRuntimeProfile{}, false
	}
	hash := sha256.Sum256([]byte(token))
	profile := h.config.ManagedRuntimeProfiles[record.Profile]
	// Build profiles retain their session-scoped artifact permissions.
	if !profile.DinD {
		profile.RepositoryPrefix = record.RepositoryPrefix
	}
	return id, profile, subtle.ConstantTimeCompare([]byte(record.TokenSHA256), []byte(hex.EncodeToString(hash[:]))) == 1 &&
		slices.Contains(profile.AllowedTenants, record.TenantID)
}

func (h *sandboxService) guestPull(w http.ResponseWriter, r *http.Request) {
	id, profile, ok := h.pullProfile(r.Header.Get("X-Akernel-Token"))
	if !ok {
		http.Error(w, "invalid collection", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), profile.PullTimeout)
	defer cancel()
	body, media, err := h.resolveGuestPull(ctx, r, id, profile)
	if err != nil {
		var upstream *transport.Error
		switch {
		case errors.Is(err, errNoCollection):
			http.Error(w, err.Error(), http.StatusForbidden)
		case errors.Is(err, errBadPull):
			http.Error(w, err.Error(), http.StatusBadRequest)
		case errors.Is(err, errNoRoute), errors.As(err, &upstream) && upstream.StatusCode == 404:
			http.NotFound(w, r)
		default:
			logrus.WithError(err).Warn("DinD image request")
			http.Error(w, "image unavailable", http.StatusBadGateway)
		}
		return
	}
	if r.Method == http.MethodPost {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Docker-Content-Digest", digest.FromBytes(body).String())
	w.Header().Set("Content-Type", media)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method != http.MethodHead {
		// Start the write budget after registry work, which can take minutes.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
		_, _ = w.Write(body)
	}
}

var (
	errNoCollection = errors.New("collection unavailable")
	errBadPull      = errors.New("invalid image request")
	errNoRoute      = errors.New("unsupported registry route")
)

// Rebuild the reference instead of forwarding guest headers or credentials.
func (h *sandboxService) resolveGuestPull(ctx context.Context, r *http.Request, owner string, profile config.ManagedRuntimeProfile) ([]byte, string, error) {
	lease, err := h.managedLeases().ReadLock(ctx, owner)
	if err != nil {
		return nil, "", errNoCollection
	}
	defer lease.Close()
	if stat, err := lease.Stat(); err != nil || stat.Sys().(*syscall.Stat_t).Nlink <= 1 {
		return nil, "", errNoCollection
	}
	if r.Method == http.MethodPost {
		chain, err := digest.Parse(r.URL.Query().Get("chain"))
		if err != nil || chain.Algorithm() != digest.SHA256 {
			return nil, "", errBadPull
		}
		return nil, "", h.prepareDinD(ctx, owner, chain.String(), profile, false)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v2/")
	if path == "" {
		return []byte("{}"), "application/json", nil
	}
	host := r.URL.Query().Get("ns")
	end := strings.LastIndexByte(path, '/')
	if end < 0 {
		return nil, "", errNoRoute
	}
	prefix, key := path[:end], path[end+1:]
	repo, blob := strings.CutSuffix(prefix, "/blobs")
	if !blob {
		var ok bool
		repo, ok = strings.CutSuffix(prefix, "/manifests")
		if !ok {
			return nil, "", errNoRoute
		}
	}
	registry, err := name.NewRegistry(host, name.StrictValidation)
	if err != nil || repo == "" || key == "" {
		return nil, "", errBadPull
	}
	location := registry.Name() + "/" + repo
	var ref name.Reference
	if blob || strings.HasPrefix(key, "sha256:") {
		ref, err = name.NewDigest(location+"@"+key, name.StrictValidation)
	} else {
		ref, err = name.NewTag(location+":"+key, name.StrictValidation)
	}
	if err != nil || ref.Context().RegistryStr() != registry.Name() {
		return nil, "", errBadPull
	}
	if !profile.DinD && (host != profile.Registry || !strings.HasPrefix(key, "sha256:") ||
		profile.RepositoryPrefix == "" || !strings.HasPrefix(repo, profile.RepositoryPrefix) ||
		filepath.Clean(repo) != repo) {
		return nil, "", errNoCollection
	}
	convert := profile.DinD && host == profile.Registry && !slices.Contains(dockerHubAuthorities, registry.Name())
	return h.imageMod.DinDMetadata(ctx, owner, ref, blob, convert)
}

func (h *sandboxService) prepareDinD(ctx context.Context, owner, chain string, profile config.ManagedRuntimeProfile, live bool) error {
	return h.imageMod.PrepareDinD(ctx, owner, chain, profile.OCIFallbackOnNydusError, func(backend string) error {
		return h.bindManagedImage(ctx, owner, chain, backend, live)
	})
}
