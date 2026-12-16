package hosthealth

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/server/hostmetrics"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

type healthReceiver struct {
	rpcpb.UnimplementedSliverRPCServer
	store   *hostmetrics.Registry
	results chan error
}

func (s *healthReceiver) ReportHostMetrics(stream rpcpb.SliverRPC_ReportHostMetricsServer) (err error) {
	defer func() { s.results <- err }()
	ctx := hostmetrics.WithReporter(stream.Context(), "test", false, true)
	ids := metadata.ValueFromIncomingContext(ctx, hostmetrics.RegistrationHeader)
	if len(ids) != 1 {
		return errors.New("missing registration")
	}
	reg, err := s.store.BeginReport(ctx, ids[0], "test")
	if err != nil {
		return err
	}
	defer reg.EndReport()
	for range 2 {
		sample, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := reg.Report(sample); err != nil {
			return err
		}
	}
	return nil
}

// Exercise actual counter sampling, serialization and server validation
// entirely in memory. No credentials or jobs are needed.
func TestHostMetricsRoundTrip(t *testing.T) {
	store := hostmetrics.NewRegistry()
	reg := store.Register(hostmetrics.Source{Kind: clientpb.HostMetricsKind_CRACKSTATION, Name: "test", HostUUID: "test", Owner: "test"}, true)
	defer reg.Close()
	receiver := &healthReceiver{store: store, results: make(chan error, 1)}
	listener := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	defer srv.Stop()
	rpcpb.RegisterSliverRPCServer(srv, receiver)
	go func() { _ = srv.Serve(listener) }()
	conn, err := grpc.NewClient("passthrough:///metrics", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	Start(ctx, rpcpb.NewSliverRPCClient(conn), metadata.Pairs(hostmetrics.RegistrationHeader, reg.ID))
	select {
	case err := <-receiver.results:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	got, _ := store.Read(&clientpb.HostMetricsQuery{IncludeGPU: true, IncludeHistory: true}, nil)
	if len(got.Sources) != 1 {
		t.Fatal("missing source")
	}
	node := got.Sources[0]
	if node.State != clientpb.HostMetricsState_LIVE || node.Hardware.GetLogicalCPUs() == 0 || node.Current == nil || len(node.History) != 138 {
		t.Fatal("missing current reading or history")
	}
	// The most recent populated second must preserve the exact values,
	// including optional GPU counters and measured zeros.
	var latest *clientpb.HostMetricsBucket
	for _, b := range node.History {
		if b.SampleCount > 0 {
			latest = b
		}
	}
	if latest == nil || latest.DurationSeconds != 1 || !proto.Equal(node.Current, latest.Average) || !proto.Equal(node.Current, latest.Peak) {
		t.Fatal("current host and GPU counters did not reach chart history")
	}
	if len(node.Current.GPUs) != len(node.Hardware.GPUs) {
		t.Fatal("GPU readings do not match inventory")
	}
	t.Logf("local hardware reported %d GPU(s)", len(node.Hardware.GPUs))
	for _, g := range node.Current.GPUs {
		t.Logf("GPU sensor presence: utilization=%t memory=%t temperature=%t", g.UtilizationPercent != nil, g.MemoryUsedBytes != nil, g.TemperatureCelsius != nil)
	}
}
