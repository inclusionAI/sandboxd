// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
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

// Acquire reserves one submission window. Hashing the destination (including
// its tag) into 4096 slots bounds the object count. A hash collision can delay
// conversion but never lets two nodes submit to the same tag simultaneously.
func (g *leaseGate) Acquire(ctx context.Context, target string) (bool, error) {
	if g == nil {
		return true, nil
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
		return false, leaseError(err)
	} else {
		spec := lease.Spec
		if lease.Labels[leaseLabel] != leasePurpose || lease.ResourceVersion == "" || lease.DeletionTimestamp != nil ||
			spec.RenewTime == nil || spec.RenewTime.IsZero() || spec.LeaseDurationSeconds == nil || *spec.LeaseDurationSeconds != leaseSeconds ||
			spec.HolderIdentity == nil || len(*spec.HolderIdentity) != len(holder) || (*spec.HolderIdentity)[:3] != holder[:3] {
			return false, errors.New("invalid or foreign conversion lease")
		}
		if _, err := hex.DecodeString(*spec.HolderIdentity); err != nil {
			return false, errors.New("invalid conversion lease holder")
		}
		if now.Time.Before(spec.RenewTime.Add(time.Duration(leaseSeconds) * time.Second)) {
			return false, nil
		}
	}
	duration := leaseSeconds
	lease.Spec = coordination.LeaseSpec{HolderIdentity: &holder, RenewTime: &now, LeaseDurationSeconds: &duration}
	if create {
		_, err = g.leases.Create(ctx, lease, metav1.CreateOptions{})
	} else {
		// Preserve resourceVersion from Get so only one contender can win.
		_, err = g.leases.Update(ctx, lease, metav1.UpdateOptions{})
	}
	if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
		return false, nil
	}
	if err != nil {
		return false, leaseError(err)
	}
	return true, nil
}

func leaseError(err error) error {
	if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
		return errors.New("conversion lease access denied")
	}
	return errors.New("conversion lease request failed")
}
