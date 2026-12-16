package crackstation

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/server/hostmetrics"
	"github.com/sliverarmory/sliver-crackstation/pkg/operatorconfig"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type hostReportingClient struct {
	rpcpb.SliverRPCClient
	opened chan context.Context
}

func (c hostReportingClient) ReportHostMetrics(ctx context.Context, _ ...grpc.CallOption) (rpcpb.SliverRPC_ReportHostMetricsClient, error) {
	c.opened <- ctx
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestHostMetricsRegistration(t *testing.T) {
	for _, tc := range []struct {
		name             string
		disabled, legacy bool
	}{
		{"negotiated", false, false},
		{"legacy", false, true},
		{"opt-out", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			finish := make(chan struct{})
			mock := &mockSliverRPC{CrackstationRegisterFunc: func(_ *clientpb.Crackstation, stream rpcpb.SliverRPC_CrackstationRegisterServer) error {
				capability := metadata.ValueFromIncomingContext(stream.Context(), hostmetrics.CapabilityHeader)
				if slices.Equal(capability, []string{"v1"}) == tc.disabled {
					t.Error("unexpected metrics advertisement")
				}
				header := metadata.MD{}
				if !tc.legacy {
					header.Set(hostmetrics.RegistrationHeader, "assigned")
				}
				if err := stream.SendHeader(header); err != nil {
					return err
				}
				select {
				case <-finish:
					return nil
				case <-stream.Context().Done():
					return stream.Context().Err()
				}
			}}
			client := hostReportingClient{newBufConnClient(t, mock), make(chan context.Context, 1)}
			server := &SliverServer{
				Crackstation: &Crackstation{Name: "test", hashcat: newScriptHashcat(t, "exit 0"), DisableHostMetrics: tc.disabled},
				Config:       &operatorconfig.ClientConfig{Operator: "test"}, rpc: client,
			}
			events, err := server.Events(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var report context.Context
			if !tc.disabled && !tc.legacy {
				select {
				case report = <-client.opened:
					md, _ := metadata.FromOutgoingContext(report)
					if !slices.Equal(md.Get(hostmetrics.RegistrationHeader), []string{"assigned"}) {
						t.Fatal("registration mismatch")
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			close(finish)
			select {
			case _, ok := <-events:
				if ok {
					t.Fatal("unexpected event")
				}
			case <-ctx.Done():
				t.Fatal("registration did not end")
			}
			if report != nil && report.Err() == nil {
				t.Fatal("reporter outlived registration")
			}
			if len(client.opened) > 0 {
				t.Fatal("unexpected reporting stream")
			}
		})
	}
}
