// Package hosthealth adds optional physical GPU measurements to the shared
// host reporter. It has no access to jobs or their inputs and outputs.
package hosthealth

import (
	"context"
	"maps"
	"slices"
	"sync/atomic"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/server/hostmetrics"
	"google.golang.org/grpc/metadata"
)

type device struct {
	hardware *clientpb.GPUHardware
	values   *clientpb.GPUMetricsValues
}

var shared = hostmetrics.NewReporter(platformProbes.addGPUs)

// Advertise opts into the host metrics protocol on the registration RPC.
func Advertise(ctx context.Context) context.Context {
	return metadata.AppendToOutgoingContext(ctx, hostmetrics.CapabilityHeader, "v1")
}

// Start starts a reporting stream only if a compatible server confirmed
// registration. Cancel the supplied context when the registration closes.
func Start(ctx context.Context, rpc rpcpb.SliverRPCClient, header metadata.MD) {
	ids := header.Get(hostmetrics.RegistrationHeader)
	if len(ids) == 1 && ids[0] != "" {
		go shared.Report(ctx, rpc, ids[0])
	}
}

// The shared reporter calls addGPUs serially. Driver calls can outlive their
// deadline, so allow only one outstanding call per provider. Keep inventory
// across timeouts, but never reuse an earlier measurement.
type gpuProbe struct {
	read      func(context.Context) []device
	busy      atomic.Bool
	inventory []device
}

type gpuProbes []*gpuProbe

func (probes gpuProbes) addGPUs(reading *clientpb.HostMetricsReading) {
	// Leave enough time between consecutive reports even when a slow
	// sample is followed by an immediate one.
	ctx, cancel := context.WithTimeout(context.Background(), hostmetrics.Interval/2)
	defer cancel()
	appendDevices(reading, probes.collect(ctx))
}

func (probes gpuProbes) collect(ctx context.Context) []device {
	type result struct {
		index   int
		devices []device
	}
	results := make(chan result, len(probes))
	pending := 0
	for i, probe := range probes {
		if !probe.busy.CompareAndSwap(false, true) {
			continue
		}
		pending++
		go func() {
			devices := probe.read(ctx)
			probe.busy.Store(false)
			if ctx.Err() == nil {
				results <- result{i, devices}
			}
		}()
	}

	// Preserve provider priority regardless of completion order. A slow
	// driver must not mask a healthy device from another provider.
	fresh := make([][]device, len(probes))
wait:
	for range pending {
		select {
		case r := <-results:
			fresh[r.index] = r.devices
			p := probes[r.index]
			p.inventory = nil
			for _, d := range r.devices {
				p.inventory = append(p.inventory, device{hardware: d.hardware, values: &clientpb.GPUMetricsValues{ID: d.hardware.GetID()}})
			}
		case <-ctx.Done():
			break wait
		}
	}
	var devices []device
	for i, p := range probes {
		if fresh[i] == nil {
			devices = append(devices, p.inventory...)
		}
	}
	for _, list := range fresh {
		devices = append(devices, list...)
	}
	return devices
}

// Deduplicate OS and driver views of the same device. The driver provider
// comes last and supersedes its generic PCI entry. Stable ordering avoids
// sending the hardware inventory again after enumeration order changes.
func appendDevices(reading *clientpb.HostMetricsReading, devices []device) {
	byID := make(map[string]device, len(devices))
	for _, d := range devices {
		id := d.hardware.GetID()
		if id == "" || len(id) > 128 || d.values.GetID() != id || len(d.hardware.Name) > 256 {
			continue
		}
		if total := d.hardware.GetMemoryTotalBytes(); total > 0 && d.values.GetMemoryUsedBytes() > float64(total) {
			d.values.MemoryUsedBytes = nil
		}
		if t := d.values.GetTemperatureCelsius(); t < -273.15 || t > 1000 {
			d.values.TemperatureCelsius = nil
		}
		byID[id] = d
	}
	for i, id := range slices.Sorted(maps.Keys(byID)) {
		if i >= 16 {
			break
		}
		d := byID[id]
		reading.Hardware.GPUs = append(reading.Hardware.GPUs, d.hardware)
		reading.Values.GPUs = append(reading.Values.GPUs, d.values)
	}
}
