//go:build linux || darwin

package hosthealth

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/bishopfox/sliver/protobuf/clientpb"
)

var drmPCIAddress = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]$`)

type drmDir string

func (dir drmDir) attr(name string) string {
	b, err := os.ReadFile(filepath.Join(string(dir), name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// A missing, inaccessible or malformed sensor must not look like an idle GPU.
func (dir drmDir) gauge(name string, divisor float64) *float64 {
	n, err := strconv.ParseInt(dir.attr(name), 10, 64)
	if err != nil || (n < 0 && name != "temp1_input") {
		return nil
	}
	v := float64(n) / divisor
	return &v
}

func (dir drmDir) pciID() string {
	// PCI_SLOT_NAME is stable across DRM card renumbering. Some sysfs mounts
	// expose only the device link, which normally ends in the same PCI BDF.
	for _, line := range strings.Split(dir.attr("uevent"), "\n") {
		if slot, ok := strings.CutPrefix(line, "PCI_SLOT_NAME="); ok && drmPCIAddress.MatchString(strings.ToLower(slot)) {
			return "pci:" + strings.ToLower(slot)
		}
	}
	if path, err := filepath.EvalSymlinks(string(dir)); err == nil {
		if slot := strings.ToLower(filepath.Base(path)); drmPCIAddress.MatchString(slot) {
			return "pci:" + slot
		}
	}
	return ""
}

func linuxGPUs(ctx context.Context, sysfsRoot string) []device {
	if ctx.Err() != nil {
		return nil
	}
	drm := filepath.Join(sysfsRoot, "class", "drm")
	cards, err := os.ReadDir(drm)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var devices []device
	for _, card := range cards {
		if ctx.Err() != nil {
			return nil
		}
		number, ok := strings.CutPrefix(card.Name(), "card")
		if _, err := strconv.ParseUint(number, 10, 32); !ok || err != nil {
			continue // Ignore connectors, render nodes and control nodes.
		}
		cardDir := drmDir(filepath.Join(drm, card.Name()))
		dir := drmDir(filepath.Join(string(cardDir), "device"))
		var vendor string
		switch strings.ToLower(dir.attr("vendor")) {
		case "0x1002":
			vendor = "AMD"
		case "0x8086":
			vendor = "Intel"
		case "0x10de":
			vendor = "NVIDIA"
		default:
			continue
		}
		id := dir.pciID()
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		name := strings.ToValidUTF8(dir.attr("product_name"), "")
		if name == "" {
			name = strings.TrimSpace(vendor + " " + dir.attr("device"))
		}
		h := &clientpb.GPUHardware{ID: id, Vendor: vendor, Name: name}
		v := &clientpb.GPUMetricsValues{ID: id}
		if total, err := strconv.ParseUint(dir.attr("mem_info_vram_total"), 10, 64); err == nil && total > 0 {
			h.MemoryTotalBytes = &total
		}
		v.MemoryUsedBytes = dir.gauge("mem_info_vram_used", 1)
		if busy := dir.gauge("gpu_busy_percent", 1); busy != nil && *busy <= 100 {
			v.UtilizationPercent = busy
		}
		if vendor == "Intel" {
			// i915 and Xe expose actual and requested clocks separately.
			v.CoreMHz = cardDir.gauge("gt_act_freq_mhz", 1)
			if v.CoreMHz == nil {
				v.CoreMHz = dir.gauge("tile0/gt0/freq0/act_freq", 1)
			}
		}
		dir.readHWMon(ctx, h, v)
		if ctx.Err() != nil {
			return nil
		}
		devices = append(devices, device{hardware: h, values: v})
	}
	return devices
}

func (dir drmDir) readHWMon(ctx context.Context, h *clientpb.GPUHardware, v *clientpb.GPUMetricsValues) {
	root := filepath.Join(string(dir), "hwmon")
	entries, _ := os.ReadDir(root)
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if !strings.HasPrefix(entry.Name(), "hwmon") {
			continue
		}
		sensor := drmDir(filepath.Join(root, entry.Name()))
		switch sensor.attr("name") {
		case "", "amdgpu", "radeon", "i915", "xe", "nouveau", "nvidia":
		default:
			continue // Skip tile-specific and unrelated sensors.
		}
		v.TemperatureCelsius = sensor.gauge("temp1_input", 1e3)
		// AMD APUs may expose combined SoC power here.
		v.PowerWatts = sensor.gauge("power1_input", 1e6)
		if v.PowerWatts == nil {
			v.PowerWatts = sensor.gauge("power1_average", 1e6)
		}
		h.PowerLimitWatts = sensor.gauge("power1_cap", 1e6)
		if h.PowerLimitWatts == nil && h.Vendor == "Intel" {
			h.PowerLimitWatts = sensor.gauge("power1_max", 1e6)
		}
		if h.Vendor == "AMD" {
			v.CoreMHz = sensor.gauge("freq1_input", 1e6)
			v.MemoryMHz = sensor.gauge("freq2_input", 1e6)
		}
		// Report measured RPM relative to rated speed when both are available.
		rpm, limit := sensor.gauge("fan1_input", 1), sensor.gauge("fan1_max", 1)
		if rpm != nil && limit != nil && *limit > 0 && *rpm <= *limit {
			percent := *rpm * 100 / *limit
			v.FanPercent = &percent
		}
		return
	}
}
