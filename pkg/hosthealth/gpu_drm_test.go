//go:build linux || darwin

package hosthealth

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func drmFixture(t *testing.T, root, card string, files map[string]string) {
	t.Helper()
	for name, value := range files {
		path := filepath.Join(root, "class", "drm", card, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLinuxGPUsAMD(t *testing.T) {
	root := t.TempDir()
	drmFixture(t, root, "card0", map[string]string{
		"device/vendor":                      "0x1002",
		"device/uevent":                      "DRIVER=amdgpu\nPCI_SLOT_NAME=0000:AB:0C.0\nMODALIAS=pci",
		"device/product_name":                "Example GPU",
		"device/mem_info_vram_total":         "8589934592",
		"device/mem_info_vram_used":          "1073741824",
		"device/gpu_busy_percent":            "0",
		"device/hwmon/hwmon9/name":           "amdgpu",
		"device/hwmon/hwmon9/temp1_input":    "54375",
		"device/hwmon/hwmon9/power1_average": "45250000",
		"device/hwmon/hwmon9/power1_cap":     "240000000",
		"device/hwmon/hwmon9/freq1_input":    "1510000000",
		"device/hwmon/hwmon9/freq2_input":    "875000000",
		"device/hwmon/hwmon9/fan1_input":     "750",
		"device/hwmon/hwmon9/fan1_max":       "3000",
	})
	for card, id := range map[string]string{"card1": "0000:ab:0c.0", "card0-DP-1": "0000:04:00.0", "renderD128": "0000:05:00.0"} {
		drmFixture(t, root, card, map[string]string{
			"device/vendor": "0x1002",
			"device/uevent": "PCI_SLOT_NAME=" + id,
		})
	}
	got := linuxGPUs(context.Background(), root)
	if len(got) != 1 {
		t.Fatalf("got %d devices, want one physical card", len(got))
	}
	h, v := got[0].hardware, got[0].values
	if h.ID != "pci:0000:ab:0c.0" || h.ID != v.ID || h.Name != "Example GPU" || h.Vendor != "AMD" ||
		h.GetMemoryTotalBytes() != 8589934592 || h.GetPowerLimitWatts() != 240 {
		t.Fatalf("unexpected inventory: %v", h)
	}
	if v.UtilizationPercent == nil || *v.UtilizationPercent != 0 || v.GetMemoryUsedBytes() != 1073741824 ||
		v.GetTemperatureCelsius() != 54.375 || v.GetPowerWatts() != 45.25 || v.GetFanPercent() != 25 ||
		v.GetCoreMHz() != 1510 || v.GetMemoryMHz() != 875 {
		t.Fatalf("unexpected sensor values: %v", v)
	}
}

func TestLinuxGPUsIntelSparseSensors(t *testing.T) {
	root := t.TempDir()
	drmFixture(t, root, "card2", map[string]string{
		"device/vendor":                   "0x8086",
		"device/device":                   "0x1234",
		"device/uevent":                   "PCI_SLOT_NAME=0000:00:02.0",
		"gt_act_freq_mhz":                 "650",
		"gt_cur_freq_mhz":                 "900",
		"device/gpu_busy_percent":         "101",
		"device/mem_info_vram_used":       "-1",
		"device/hwmon/hwmon0/name":        "i915_gt0",
		"device/hwmon/hwmon0/temp1_input": "10000",
		"device/hwmon/hwmon1/name":        "i915",
		"device/hwmon/hwmon1/temp1_input": "unavailable",
		"device/hwmon/hwmon1/power1_max":  "65000000",
		"device/hwmon/hwmon1/fan1_input":  "500",
		"device/hwmon/hwmon1/fan1_max":    "0",
	})
	drmFixture(t, root, "card3", map[string]string{
		"device/vendor":                   "0x8086",
		"device/uevent":                   "PCI_SLOT_NAME=0000:03:00.0",
		"device/tile0/gt0/freq0/act_freq": "1400",
	})
	got := linuxGPUs(context.Background(), root)
	if len(got) != 2 {
		t.Fatalf("got %d Intel cards, want 2", len(got))
	}
	h, v := got[0].hardware, got[0].values
	if h.Vendor != "Intel" || h.GetPowerLimitWatts() != 65 || h.MemoryTotalBytes != nil || h.UnifiedMemory != nil {
		t.Fatalf("unexpected inventory: %v", h)
	}
	if v.GetCoreMHz() != 650 || got[1].values.GetCoreMHz() != 1400 || v.UtilizationPercent != nil ||
		v.MemoryUsedBytes != nil || v.FanPercent != nil || v.TemperatureCelsius != nil || v.PowerWatts != nil {
		t.Fatalf("unexpected sensor values: %v, %v", v, got[1].values)
	}
}

func TestLinuxGPUsDeviceLinkAndCancellation(t *testing.T) {
	root := t.TempDir()
	if got := linuxGPUs(context.Background(), root); len(got) != 0 {
		t.Fatal("expected empty result without DRM")
	}
	dir := filepath.Join(root, "class", "drm", "card10")
	drmFixture(t, root, "card10", map[string]string{"0000:01:00.0/vendor": "0x10de"})
	if err := os.Symlink("0000:01:00.0", filepath.Join(dir, "device")); err != nil {
		t.Fatal(err)
	}
	drmFixture(t, root, "card11", map[string]string{"device/vendor": "0x1002", "device/uevent": "PCI_SLOT_NAME=invalid"})
	got := linuxGPUs(context.Background(), root)
	if len(got) != 1 || got[0].hardware.ID != "pci:0000:01:00.0" || got[0].hardware.Vendor != "NVIDIA" {
		t.Fatalf("unexpected PCI link result: %v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := linuxGPUs(ctx, root); len(got) != 0 {
		t.Fatal("enumerated devices after cancellation")
	}
}
