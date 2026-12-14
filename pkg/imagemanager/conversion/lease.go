// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"slices"
	"time"

	coordination "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	typed "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/rest"
)

const (
	leaseLabel         = "sandboxd.akernel.io/lease"
	leasePurpose       = "nydus-conversion"
	leaseSeconds int32 = 60
)

type leaseGate struct {
	leases typed.LeaseInterface
	now    func() time.Time
}

func newLeaseGate(namespace string) (*leaseGate, error) {
	if namespace == "" {
		return nil, nil
	}
	if len(validation.IsDNS1123Label(namespace)) != 0 {
		return nil, errors.New("invalid conversion lease namespace")
	}
	cfg, err := rest.InClusterConfig()
	if errors.Is(err, os.ErrNotExist) {
		// AKernel's systemd runtime exposes the same projected identity at
		// the path used by pkg/resourcemanager instead of under /var/run.
		cfg = &rest.Config{
			Host:            "https://" + net.JoinHostPort(os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")),
			BearerTokenFile: "/etc/k8s_secrets/token",
			TLSClientConfig: rest.TLSClientConfig{CAFile: "/etc/k8s_secrets/ca.crt"},
		}
	} else if err != nil {
		return nil, errors.New("conversion lease coordination requires an in-cluster service account")
	}
	client, err := typed.NewForConfig(cfg)
	if err != nil {
		return nil, errors.New("cannot initialize conversion lease client")
	}
	return &leaseGate{leases: client.Leases(namespace), now: time.Now}, nil
}

// claim reserves one submission window. Hashing the destination (including
// its tag) into 4096 slots bounds the object count. A hash collision can delay
// conversion but never lets two nodes submit to the same tag simultaneously.
func (g *leaseGate) claim(ctx context.Context, target string) (*coordination.Lease, error) {
	if g == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte(target))
	holder := hex.EncodeToString(hash[:])
	name := "sandboxd-nydus-" + holder[:3]
	lease, err := g.leases.Get(ctx, name, metav1.GetOptions{})
	create := apierrors.IsNotFound(err)
	now := metav1.NewMicroTime(g.now().UTC())
	if create {
		lease = &coordination.Lease{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{leaseLabel: leasePurpose}}}
	} else if err != nil {
		return nil, leaseError(err)
	} else {
		spec := lease.Spec
		if lease.Labels[leaseLabel] != leasePurpose || lease.ResourceVersion == "" || lease.DeletionTimestamp != nil ||
			spec.RenewTime == nil || spec.RenewTime.IsZero() || spec.LeaseDurationSeconds == nil || *spec.LeaseDurationSeconds != leaseSeconds ||
			spec.HolderIdentity == nil || len(*spec.HolderIdentity) != len(holder) || (*spec.HolderIdentity)[:3] != holder[:3] {
			return nil, errors.New("invalid or foreign conversion lease")
		}
		if _, err := hex.DecodeString(*spec.HolderIdentity); err != nil {
			return nil, errors.New("invalid conversion lease holder")
		}
		if now.Time.Before(spec.RenewTime.Add(time.Duration(leaseSeconds) * time.Second)) {
			return nil, nil
		}
	}
	duration := leaseSeconds
	lease.Spec = coordination.LeaseSpec{HolderIdentity: &holder, RenewTime: &now, LeaseDurationSeconds: &duration}
	if create {
		lease, err = g.leases.Create(ctx, lease, metav1.CreateOptions{})
	} else {
		// Preserve resourceVersion from Get so only one contender can win.
		lease, err = g.leases.Update(ctx, lease, metav1.UpdateOptions{})
	}
	if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
		return nil, nil
	}
	if err != nil {
		return nil, leaseError(err)
	}
	return lease, nil
}

func leaseError(err error) error {
	if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
		return errors.New("conversion lease access denied")
	}
	return errors.New("conversion lease request failed")
}

// expireUnused yields a claim that was never reserved for a POST. Keep
// the retry budgets and holder intact. The resourceVersion of this exact
// claim fences off later reservations and other holders. If the CAS fails,
// leave the normal expiry in effect.
func (g *leaseGate) expireUnused(ctx context.Context, lease *coordination.Lease) {
	if lease == nil || lease.ResourceVersion == "" || lease.Spec.RenewTime == nil {
		return
	}
	expired := lease.DeepCopy()
	renew := metav1.NewMicroTime(lease.Spec.RenewTime.Add(-time.Duration(leaseSeconds) * time.Second))
	expired.Spec.RenewTime = &renew
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _ = g.leases.Update(ctx, expired, metav1.UpdateOptions{})
}

const (
	attemptsAnnotation = "sandboxd.akernel.io/retry-budget"
	maxAttempts        = 6
)

func retryDelay(failures int) time.Duration { return (30 * time.Second) << min(failures, 4) }

// Keep a small rolling budget per conversion recipe in the same Lease as
// the destination lock. Multiple recipes can share a slot, either because
// of a hash collision or because the source digest changed.
type attemptBudget struct {
	Issued     []int64 `json:"issued"`
	FailedTask string  `json:"failedTask,omitempty"`
	FailedAt   int64   `json:"failedAt,omitempty"`
}

// Debit an attempt before POST, even when its response is lost. The CAS
// also fences out a submitter whose claim has since been replaced. A GET,
// task poll or Registry check never consumes an attempt.
func (g *leaseGate) reserve(ctx context.Context, lease *coordination.Lease, stage string, last buildTask) (time.Duration, bool, error) {
	now := g.now()
	if lease.ResourceVersion == "" || lease.Spec.RenewTime == nil || now.Sub(lease.Spec.RenewTime.Time) >= time.Duration(leaseSeconds)*time.Second {
		return 0, false, errors.New("invalid or expired conversion lease")
	}
	budgets := make(map[string]attemptBudget)
	if raw, ok := lease.Annotations[attemptsAnnotation]; ok {
		if json.Unmarshal([]byte(raw), &budgets) != nil || budgets == nil {
			return 0, false, errors.New("invalid conversion retry budgets")
		}
	}
	cutoff := now.Add(-time.Hour).UnixMilli()
	for key, b := range budgets {
		if len(b.Issued) > maxAttempts || !slices.IsSorted(b.Issued) {
			return 0, false, errors.New("invalid conversion attempt history")
		}
		b.Issued = slices.DeleteFunc(b.Issued, func(t int64) bool { return t <= cutoff })
		if len(b.Issued) == 0 {
			delete(budgets, key)
		} else {
			budgets[key] = b
		}
	}
	b := budgets[stage]
	if len(b.Issued) == maxAttempts {
		return time.UnixMilli(b.Issued[0]).Add(time.Hour).Sub(now), true, nil
	}
	// Repeated observations of a single failure must not restart its clock.
	// Missing completion timestamps are anchored at the first observation.
	failure := last.Status == "failed" || last.Status == "canceled"
	changed := failure && last.ID != "" && last.ID != b.FailedTask && len(b.Issued) > 0
	if changed {
		b.FailedTask = last.ID
		finished := last.FinishedAt
		if finished.IsZero() || finished.After(now) {
			finished = now
		}
		b.FailedAt = finished.UnixMilli()
	}
	var delay time.Duration
	if n := len(b.Issued); n != 0 {
		anchor := time.UnixMilli(max(b.Issued[n-1], b.FailedAt))
		delay = anchor.Add(retryDelay(n - 1)).Sub(now)
	}
	if delay <= 0 {
		b.Issued = append(b.Issued, now.UnixMilli())
	} else if !changed {
		return delay, false, nil
	}
	budgets[stage] = b
	data, err := json.Marshal(budgets)
	if err != nil || len(data) > 128<<10 {
		return 0, false, errors.New("conversion retry budgets exceed lease capacity")
	}
	if lease.Annotations == nil {
		lease.Annotations = make(map[string]string)
	}
	lease.Annotations[attemptsAnnotation] = string(data)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := g.leases.Update(ctx, lease, metav1.UpdateOptions{}); err != nil {
		return 0, false, leaseError(err)
	}
	return max(delay, 0), false, nil
}
