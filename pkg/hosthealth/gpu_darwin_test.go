package hosthealth

import (
	"context"
	"math"
	"testing"
)

func TestAGXProperties(t *testing.T) {
	keys := map[string]uintptr{
		"model": 1, "PerformanceStatistics": 2,
		"Device Utilization %": 3, "In use system memory": 4,
	}
	var released int
	metrics := map[uintptr]float64{3: 0, 4: 4294967296}
	api := agxAPI{
		cfKey:        func(_ uintptr, key string, _ uint32) uintptr { return keys[key] },
		property:     func(_ uint32, key, _ uintptr, _ uint32) uintptr { return key },
		cfType:       func(ref uintptr) uintptr { return min(ref, 3) },
		cfStringType: func() uintptr { return 1 },
		cfDictType:   func() uintptr { return 2 },
		cfNumberType: func() uintptr { return 3 },
		cfString: func(_ uintptr, buf *byte, _ int, _ uint32) bool {
			*buf = 'M'
			return true
		},
		cfValue: func(_, key uintptr) uintptr {
			if _, found := metrics[key]; found {
				return key
			}
			return 0
		},
		cfNumber: func(ref uintptr, _ int, value *float64) bool {
			*value = metrics[ref]
			return true
		},
		cfRelease: func(uintptr) { released++ },
	}
	d := api.read(1, "agx-123")
	if d.hardware.GetID() != "agx-123" || d.values.GetID() != d.hardware.ID ||
		d.hardware.GetName() != "M" || !d.hardware.GetUnifiedMemory() || d.hardware.MemoryTotalBytes != nil {
		t.Fatalf("unexpected Apple GPU inventory %v", d.hardware)
	}
	if d.values.UtilizationPercent == nil || d.values.GetUtilizationPercent() != 0 ||
		d.values.GetMemoryUsedBytes() != 4294967296 || d.values.PowerWatts != nil {
		t.Fatalf("unexpected counters %v", d.values)
	}
	if released != 6 {
		t.Fatalf("released %d references, want four keys and two properties", released)
	}
	delete(metrics, 4)
	for _, invalid := range []float64{-1, 101, math.NaN(), math.Inf(1)} {
		metrics[3] = invalid
		if got := api.read(1, "agx-123").values; got.UtilizationPercent != nil || got.MemoryUsedBytes != nil {
			t.Fatalf("invalid or missing measurements reported %v", got)
		}
	}
}

func TestAGXCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if devices := appleGPUs(ctx); len(devices) != 0 {
		t.Fatalf("canceled read returned %d devices", len(devices))
	}
}

func TestAGXNative(t *testing.T) {
	// Intel Macs and restricted runners may expose no Apple GPU services.
	for _, d := range appleGPUs(t.Context()) {
		if d.hardware.GetID() == "" || d.values.GetID() != d.hardware.ID || !d.hardware.GetUnifiedMemory() {
			t.Fatalf("unexpected native GPU inventory %v", d.hardware)
		}
	}
}
