// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package resourcemanager

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/inclusionAI/sandboxd/pkg/networkmanager/networkacl"
)

func TestBPFMapMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader), sdkmetric.WithResource(buildResource()))
	defer provider.Shutdown(context.Background())
	available := false
	m := Module{collector: &Collector{provider: provider}}
	m.RegisterDomainMapMetrics(func(context.Context) (networkacl.DomainMapMetrics, bool) {
		return networkacl.DomainMapMetrics{Entries: 3, MaxEntries: 4, HistoryEvictions: 2, CapacityFailures: 1}, available
	})
	var result metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &result))
	require.Empty(t, result.ScopeMetrics)
	available = true
	require.NoError(t, reader.Collect(context.Background(), &result))
	host, ok := result.Resource.Set().Value("host.name")
	require.True(t, ok)
	require.NotEmpty(t, host.AsString())
	require.Len(t, result.ScopeMetrics, 1)
	got := map[string]int64{}
	for _, m := range result.ScopeMetrics[0].Metrics {
		var points []metricdata.DataPoint[int64]
		switch data := m.Data.(type) {
		case metricdata.Gauge[int64]:
			require.Contains(t, []string{"node.bpf.map.entries", "node.bpf.map.max_entries"}, m.Name)
			points = data.DataPoints
		case metricdata.Sum[int64]:
			require.True(t, data.IsMonotonic)
			require.Equal(t, metricdata.CumulativeTemporality, data.Temporality)
			points = data.DataPoints
		default:
			t.Fatalf("unexpected data %T", data)
		}
		for _, p := range points {
			name, _ := p.Attributes.Value("map_name")
			require.Equal(t, "DOMAIN_V3_MAP", name.AsString())
			key := m.Name
			if reason, ok := p.Attributes.Value("reason"); ok {
				require.Equal(t, 2, p.Attributes.Len())
				key += "/" + reason.AsString()
			} else {
				require.Equal(t, 1, p.Attributes.Len())
			}
			got[key] = p.Value
		}
	}
	require.Equal(t, map[string]int64{
		"node.bpf.map.entries": 3, "node.bpf.map.max_entries": 4,
		"node.bpf.map.history.evictions": 2, "node.bpf.map.update.failures/capacity": 1, "node.bpf.map.update.failures/other": 0,
	}, got)
}
