package hosthealth

import (
	"bytes"
	"context"
	"encoding/csv"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bishopfox/sliver/protobuf/clientpb"
)

const nvidiaQuery = "--query-gpu=pci.bus_id,name,memory.total,memory.used,utilization.gpu,temperature.gpu,power.draw,power.limit,fan.speed,clocks.gr,clocks.mem"

// Use only known driver install locations, never PATH or the working directory.
func nvidiaGPUs(ctx context.Context) []device {
	var paths []string
	switch runtime.GOOS {
	case "linux":
		paths = []string{"/usr/bin/nvidia-smi", "/usr/local/nvidia/bin/nvidia-smi", "/usr/lib/wsl/lib/nvidia-smi"}
	case "windows":
		paths = []string{`C:\Windows\System32\nvidia-smi.exe`, `C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe`}
	default:
		return nil
	}
	for _, path := range paths {
		if ctx.Err() != nil {
			return nil
		}
		if file, err := os.Stat(path); err != nil || !file.Mode().IsRegular() {
			continue
		}
		var output nvidiaOutput
		cmd := exec.CommandContext(ctx, path, nvidiaQuery, "--format=csv,noheader,nounits")
		cmd.Dir = filepath.Dir(path)
		cmd.Stdout = &output
		cmd.WaitDelay = 100 * time.Millisecond
		err := cmd.Run()
		if err != nil || ctx.Err() != nil {
			return nil
		}
		return parseNVIDIA(output)
	}
	return nil
}

type nvidiaOutput []byte

func (out *nvidiaOutput) Write(p []byte) (int, error) {
	if len(p) > (32<<10)-len(*out) {
		return 0, io.ErrShortWrite
	}
	*out = append(*out, p...)
	return len(p), nil
}

// NVSMI may display the four-digit PCI domain padded to eight digits.
var nvidiaPCI = regexp.MustCompile(`(?i)^(?:0000)?([0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7])$`)

func parseNVIDIA(output []byte) []device {
	r := csv.NewReader(bytes.NewReader(output))
	r.TrimLeadingSpace = true
	r.FieldsPerRecord = -1
	seen := make(map[string]bool)
	var devices []device
	for len(devices) < 16 {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		var col [11]string
		if err != nil || len(row) < 2 || len(row) > len(col) {
			continue
		}
		copy(col[:], row)
		pci := nvidiaPCI.FindStringSubmatch(strings.TrimSpace(col[0]))
		name := strings.TrimSpace(col[1])
		if pci == nil || len(name) > 256 || !utf8.ValidString(name) {
			continue
		}
		id := "pci:" + strings.ToLower(pci[1])
		if seen[id] {
			continue
		}
		seen[id] = true
		hw := &clientpb.GPUHardware{
			ID: id, Vendor: "NVIDIA", Name: name,
			PowerLimitWatts: nvidiaValue(col[7], 0, math.MaxUint64),
		}
		v := &clientpb.GPUMetricsValues{
			ID:                 id,
			UtilizationPercent: nvidiaValue(col[4], 0, 100),
			TemperatureCelsius: nvidiaValue(col[5], -273.15, 1000),
			PowerWatts:         nvidiaValue(col[6], 0, math.MaxUint64),
			FanPercent:         nvidiaValue(col[8], 0, 100),
			CoreMHz:            nvidiaValue(col[9], 0, math.MaxUint64),
			MemoryMHz:          nvidiaValue(col[10], 0, math.MaxUint64),
		}
		// Memory fields are in MiB even when the CLI suppresses unit labels.
		if total := nvidiaValue(col[2], 1, (1<<44)-1); total != nil {
			b := uint64(*total * (1 << 20))
			hw.MemoryTotalBytes = &b
		}
		if used := nvidiaValue(col[3], 0, (1<<44)-1); used != nil {
			*used *= 1 << 20
			if hw.MemoryTotalBytes == nil || *used <= float64(*hw.MemoryTotalBytes) {
				v.MemoryUsedBytes = used
			}
		}
		devices = append(devices, device{hardware: hw, values: v})
	}
	return devices
}

func nvidiaValue(raw string, minValue, maxValue float64) *float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || !(v >= minValue && v <= maxValue) {
		return nil
	}
	return &v
}
