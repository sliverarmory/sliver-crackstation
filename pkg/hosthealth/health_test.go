package hosthealth

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/server/hostmetrics"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func TestInventoryAndPresence(t *testing.T) {
	item := func(id string, pct float64) device {
		return device{&clientpb.GPUHardware{ID: id}, &clientpb.GPUMetricsValues{ID: id, UtilizationPercent: new(pct)}}
	}
	devices := []device{item("b", 10), item("a", 20), item("b", 0), {}, item("", 3)}
	for i := range 20 {
		devices = append(devices, item(fmt.Sprintf("z%02d", i), 2))
	}
	sample := &clientpb.HostMetricsReading{Hardware: &clientpb.HostHardware{LogicalCPUs: 3}, Values: &clientpb.HostMetricsValues{CPUPercent: new(72.0)}}
	appendDevices(sample, devices)
	if sample.Hardware.LogicalCPUs != 3 || sample.Values.GetCPUPercent() != 72 || len(sample.Hardware.GPUs) != 16 || len(sample.Values.GPUs) != 16 {
		t.Fatal("wrong inventory or lost host readings")
	}
	if sample.Hardware.GPUs[0].ID != "a" || sample.Hardware.GPUs[1].ID != "b" || sample.Values.GPUs[1].UtilizationPercent == nil || sample.Values.GPUs[1].GetUtilizationPercent() != 0 {
		t.Fatal("IDs were unstable or duplicate counters were included")
	}
}

type fakeClient struct {
	rpcpb.SliverRPCClient
	started chan context.Context
}

func (c *fakeClient) ReportHostMetrics(ctx context.Context, _ ...grpc.CallOption) (rpcpb.SliverRPC_ReportHostMetricsClient, error) {
	c.started <- ctx
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRegistrationLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	md, _ := metadata.FromOutgoingContext(Advertise(ctx))
	if got := md.Get(hostmetrics.CapabilityHeader); len(got) != 1 || got[0] != "v1" {
		t.Fatal("missing capability")
	}
	client := &fakeClient{started: make(chan context.Context, 2)}
	Start(ctx, client, nil)
	Start(ctx, client, metadata.Pairs(hostmetrics.RegistrationHeader, "private-id"))
	select {
	case report := <-client.started:
		md, _ = metadata.FromOutgoingContext(report)
		if got := md.Get(hostmetrics.RegistrationHeader); len(got) != 1 || got[0] != "private-id" {
			t.Fatal("unexpected registration")
		}
		cancel()
		select {
		case <-report.Done():
		case <-time.After(time.Second):
			t.Fatal("metrics outlived registration")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reporting never started")
	}
}

func TestHostMetricsSlowGPU(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		stuck := true
		defer func() {
			if stuck {
				close(release)
			}
		}()
		devices := func(id string, usage float64) []device {
			return []device{{
				hardware: &clientpb.GPUHardware{ID: id},
				values:   &clientpb.GPUMetricsValues{ID: id, UtilizationPercent: &usage},
			}}
		}
		calls := 0
		probes := gpuProbes{
			{read: func(context.Context) []device {
				calls++
				if calls == 2 {
					<-release // Simulate an uninterruptible driver call.
				}
				return devices("a", float64(calls))
			}},
			{read: func(context.Context) []device { return devices("b", 38) }},
		}
		sample := func() *clientpb.HostMetricsReading {
			r := &clientpb.HostMetricsReading{Hardware: &clientpb.HostHardware{}, Values: &clientpb.HostMetricsValues{CPUPercent: new(53.0)}}
			probes.addGPUs(r)
			return r
		}
		if first := sample(); len(first.Values.GPUs) != 2 || first.Values.GPUs[0].GetUtilizationPercent() != 1 {
			t.Fatal("initial GPU inventory missing")
		}
		start := time.Now()
		for range 2 {
			r := sample()
			if len(r.Hardware.GPUs) != 2 || len(r.Values.GPUs) != 2 || r.Values.GPUs[0].UtilizationPercent != nil || r.Values.GPUs[1].GetUtilizationPercent() != 38 || r.Values.GetCPUPercent() != 53 {
				t.Fatal("timeout erased inventory, replayed a stale reading or suppressed another measurement")
			}
		}
		synctest.Wait()
		if time.Since(start) > hostmetrics.Interval/2 || calls != 2 {
			t.Fatal("reporting stalled or a second driver call started")
		}
		close(release)
		stuck = false
		synctest.Wait()
		if r := sample(); len(r.Values.GPUs) != 2 || r.Values.GPUs[0].GetUtilizationPercent() != 3 {
			t.Fatal("GPU did not recover after timeout")
		}
	})
}
