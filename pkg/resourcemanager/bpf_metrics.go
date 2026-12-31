// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package resourcemanager

import (
	"context"

	"github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/inclusionAI/sandboxd/pkg/networkmanager/networkacl"
)

// RegisterDomainMapMetrics connects the active ACL manager to the existing
// node reader. Nodes without a BPF map do not report fabricated zeroes.
func (m *Module) RegisterDomainMapMetrics(read func(context.Context) (networkacl.DomainMapMetrics, bool)) {
	if m.collector == nil {
		return
	}
	if err := registerDomainMapMetrics(m.collector.provider.Meter("resource-manager"), read); err != nil {
		logrus.Warnf("resourcemanager: register domain map metrics: %v", err)
	}
}

func registerDomainMapMetrics(meter metric.Meter, read func(context.Context) (networkacl.DomainMapMetrics, bool)) error {
	entries, err := meter.Int64ObservableGauge("node.bpf.map.entries", metric.WithDescription("Occupied BPF map keys"))
	if err != nil {
		return err
	}
	capacity, err := meter.Int64ObservableGauge("node.bpf.map.max_entries", metric.WithDescription("Maximum BPF map keys"))
	if err != nil {
		return err
	}
	evictions, err := meter.Int64ObservableCounter("node.bpf.map.history.evictions", metric.WithDescription("Delivery-only peer keys evicted to make room"))
	if err != nil {
		return err
	}
	failures, err := meter.Int64ObservableCounter("node.bpf.map.update.failures", metric.WithDescription("BPF map update errors including recovered attempts"))
	if err != nil {
		return err
	}
	name := attribute.String("map_name", "DOMAIN_V3_MAP")
	_, err = meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		v, ok := read(ctx)
		if !ok {
			return nil
		}
		attrs := metric.WithAttributes(name)
		o.ObserveInt64(entries, v.Entries, attrs)
		o.ObserveInt64(capacity, v.MaxEntries, attrs)
		o.ObserveInt64(evictions, v.HistoryEvictions, attrs)
		o.ObserveInt64(failures, v.CapacityFailures, metric.WithAttributes(name, attribute.String("reason", "capacity")))
		o.ObserveInt64(failures, v.OtherFailures, metric.WithAttributes(name, attribute.String("reason", "other")))
		return nil
	}, entries, capacity, evictions, failures)
	return err
}
