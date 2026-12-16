package hosthealth

import (
	"context"
	"io"
	"testing"
)

func TestNVIDIAReadings(t *testing.T) {
	rows := "00000000:AB:00.0, \"NVIDIA GPU, A\", 24576, 2048, 39, 61, 95.25, 350, 41, 1425, 5001\r\n" +
		"0001:03:00.0, NVIDIA B, [N/A], 0, 0, N/A, [Not Supported], , 0\r\n"
	got := parseNVIDIA([]byte(rows))
	if len(got) != 2 {
		t.Fatalf("got %d devices, want 2", len(got))
	}
	h, v := got[0].hardware, got[0].values
	if h.ID != "pci:0000:ab:00.0" || h.ID != v.ID || h.Vendor != "NVIDIA" || h.Name != "NVIDIA GPU, A" ||
		h.GetMemoryTotalBytes() != 24576<<20 || h.GetPowerLimitWatts() != 350 || h.UnifiedMemory != nil {
		t.Errorf("unexpected inventory: %v", h)
	}
	if v.GetMemoryUsedBytes() != 2048<<20 || v.GetUtilizationPercent() != 39 || v.GetTemperatureCelsius() != 61 ||
		v.GetPowerWatts() != 95.25 || v.GetFanPercent() != 41 || v.GetCoreMHz() != 1425 || v.GetMemoryMHz() != 5001 {
		t.Errorf("unexpected values: %v", v)
	}
	h, v = got[1].hardware, got[1].values
	if h.ID != "pci:0001:03:00.0" || h.MemoryTotalBytes != nil || h.PowerLimitWatts != nil ||
		v.TemperatureCelsius != nil || v.PowerWatts != nil || v.CoreMHz != nil || v.MemoryMHz != nil {
		t.Errorf("incorrect missing fields: %v, %v", h, v)
	}
	if v.MemoryUsedBytes == nil || *v.MemoryUsedBytes != 0 || v.UtilizationPercent == nil || *v.UtilizationPercent != 0 ||
		v.FanPercent == nil || *v.FanPercent != 0 {
		t.Errorf("measured zeros missing: %v", v)
	}
}

func TestNVIDIAInvalidReadings(t *testing.T) {
	rows := "driver warning\ninvalid, bad PCI\n0000:01:00.9, bad function\n" +
		"0000:03:00.0, GPU, 1024, 1025, 101, NaN, -1, +Inf, 120, invalid, -45\n" +
		"00000000:03:00.0, duplicate\n"
	got := parseNVIDIA([]byte(rows))
	if len(got) != 1 || got[0].hardware.Name != "GPU" || got[0].hardware.PowerLimitWatts != nil {
		t.Fatalf("unexpected inventory: %v", got)
	}
	v := got[0].values
	if v.MemoryUsedBytes != nil || v.UtilizationPercent != nil || v.TemperatureCelsius != nil ||
		v.PowerWatts != nil || v.FanPercent != nil || v.CoreMHz != nil || v.MemoryMHz != nil {
		t.Errorf("invalid measurement retained: %v", v)
	}
}

func TestNVIDIABounds(t *testing.T) {
	var out nvidiaOutput
	if n, err := out.Write(make([]byte, 32<<10+1)); n != 0 || err != io.ErrShortWrite || len(out) != 0 {
		t.Fatal("oversized output was accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if len(nvidiaGPUs(ctx)) != 0 {
		t.Fatal("canceled probe returned devices")
	}
}
