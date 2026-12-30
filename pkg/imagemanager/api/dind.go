// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/opencontainers/go-digest"
	"github.com/sirupsen/logrus"
	bolt "go.etcd.io/bbolt"
)

// A pending mount has a durable backend but may have been interrupted
// before or after the bind. Only a successful bind can clear Pending.
type DinDMount struct {
	Source    string `json:"source"`
	Backend   string `json:"backend,omitempty"`
	Tag       string `json:"tag,omitempty"`
	Pending   bool   `json:"pending,omitempty"`
	Referrers bool   `json:"referrers,omitempty"`
}

func dindBucket(owner string) []byte { return []byte("dind/" + owner) }

func (w *HttpWorker) dindRecord(owner, chain string) (r DinDMount, err error) {
	err = w.mountStore.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(dindBucket(owner))
		if b == nil {
			return nil
		}
		if value := b.Get([]byte(chain)); value != nil {
			return json.Unmarshal(value, &r)
		}
		return nil
	})
	return
}

func (w *HttpWorker) saveDinD(owner, chain string, r DinDMount) error {
	value, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return w.mountStore.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(dindBucket(owner))
		if err != nil {
			return err
		}
		return b.Put([]byte(chain), value)
	})
}

func (w *HttpWorker) RegisterDinD(ctx context.Context, owner, chain, source, tag string, referrers bool) error {
	unlock, err := w.dindOperations.Acquire(ctx, owner+"/"+chain)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := w.dindRecord(owner, chain)
	// The digest GET following a tag HEAD must not erase the conversion tag.
	if err != nil || r.Backend != "" || r.Source != "" && tag == "" {
		return err
	}
	if referrers {
		repo, _, _ := strings.Cut(source, "@")
		referrers = tag == "" && slices.Contains(w.referrerRepositories, repo)
	}
	return w.saveDinD(owner, chain, DinDMount{Source: source, Tag: tag, Referrers: referrers})
}

// An empty tag alone does not authorize a lookup. It can also mean
// Docker Hub, a managed build or an older checkpoint.
func (w *HttpWorker) dindBackend(ctx context.Context, r DinDMount, source name.Digest) (string, error) {
	if !r.Referrers || r.Tag != "" || w.nydusClient == nil || !slices.Contains(w.referrerRepositories, source.Context().Name()) {
		return w.managedPullBackend(ctx, r.Tag, source)
	}
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	backend, err := w.nydusClient.FindReferrer(probe, source)
	if err != nil || backend != "" {
		return backend, err
	}
	if err := probe.Err(); err != nil {
		return "", err
	}
	w.conversion.EnqueueDigest(source)
	return source.Name(), nil
}

func (w *HttpWorker) PrepareDinD(ctx context.Context, owner, chain string, fallback bool, bind func(string) error) error {
	unlock, err := w.dindOperations.Acquire(ctx, owner+"/"+chain)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := w.dindRecord(owner, chain)
	if err != nil {
		return err
	}
	if r.Backend == "" {
		source, err := name.NewDigest(r.Source, name.StrictValidation)
		if err != nil {
			return fmt.Errorf("unresolved image chain %s", chain)
		}
		r.Backend, err = w.dindBackend(ctx, r, source)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if !fallback {
				return err
			}
			logrus.WithError(err).Warnf("Nydus probe failed, using %s", source.Name())
			r.Backend = source.Name()
		}
		r.Pending = true
		if err := w.saveDinD(owner, chain, r); err != nil {
			return err
		}
	}
	if !r.Pending {
		return nil
	}
	if err := bind(r.Backend); err != nil {
		return err
	}
	logrus.Debugf("DinD mounted owner=%s chain=%s source=%s backend=%s", owner, chain, r.Source, r.Backend)
	r.Referrers = false
	r.Tag = ""
	r.Pending = false
	return w.saveDinD(owner, chain, r)
}

func (w *HttpWorker) DinDMounts(owner string) (map[string]DinDMount, error) {
	return w.DinDImages(owner, false)
}

// Docker can reuse a prefix snapshot and skip Prepare for a pulled image.
// Checkpoints need its source even though there is no mount to recover.
func (w *HttpWorker) DinDImages(owner string, includeUnprepared bool) (map[string]DinDMount, error) {
	images := map[string]DinDMount{}
	err := w.mountStore.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(dindBucket(owner))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var r DinDMount
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			if r.Backend == "" && !includeUnprepared {
				return nil
			}
			chain, err := digest.Parse(string(k))
			if err != nil || chain.Algorithm() != digest.SHA256 {
				return fmt.Errorf("invalid DinD chain")
			}
			if r.Backend != "" && !r.Pending {
				r.Tag = ""
			}
			images[string(k)] = r
			return nil
		})
	})
	return images, err
}

// Only previously mounted images need a bind before the guest resumes.
// A source-only entry is prepared on first use.
func (w *HttpWorker) RestoreDinD(owner, chain string, image DinDMount) error {
	id, err := digest.Parse(chain)
	if err != nil || id.Algorithm() != digest.SHA256 {
		return fmt.Errorf("invalid image chain %q", chain)
	}
	src, err := name.NewDigest(image.Source, name.StrictValidation)
	if err != nil {
		return err
	}
	if image.Backend == "" {
		if image.Tag != "" {
			if _, err := conversionTag(image.Tag, src); err != nil {
				return err
			}
		}
		return w.saveDinD(owner, chain, DinDMount{Source: image.Source, Tag: image.Tag, Referrers: image.Referrers})
	}
	backend, err := name.NewDigest(image.Backend, name.StrictValidation)
	if err != nil || backend.Context() != src.Context() {
		return fmt.Errorf("invalid image backend for %s", chain)
	}
	image.Tag = ""
	image.Referrers = false
	image.Pending = true
	return w.saveDinD(owner, chain, image)
}

func (w *HttpWorker) DropDinD(owner string) error {
	return w.mountStore.db.Update(func(tx *bolt.Tx) error {
		key := dindBucket(owner)
		if tx.Bucket(key) == nil {
			return nil
		}
		return tx.DeleteBucket(key)
	})
}
