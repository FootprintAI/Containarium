// Package guardrail drives a detection engine over a set of text units,
// redacts what it flagged, re-scans the result as the gate, and signs an
// attestation a consumer can verify before it touches the data
// (docs/architecture/guardrail.md).
//
// The package detects nothing itself (#3952). Every finding comes from an
// Engine: in production, an external process implementing
// GuardrailEngineService. MockEngine exists only for contract checks
// (`guardrail engine serve --mock`), and guardrailtest.Engine only for
// tests. The one rule list left in the tree is the gateway's no-policy
// baseline (baseline.go), whose removal is tracked in #3955.
package guardrail

import (
	"context"
	"errors"

	"google.golang.org/grpc"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Engine is anything that can scan text units: in production, the gRPC
// client over a process implementing GuardrailEngineService. Offsets in the
// findings are Unicode code points into the unit's text
// (proto/containarium/v1/guardrail.proto).
type Engine interface {
	Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error)
}

// ErrNotConfigured is what every caller reports when no engine is
// configured. There is no built-in engine to fall back to: a path that
// enforces a guardrail fails closed on it, and a path that can only record
// says the text was not scanned.
var ErrNotConfigured = errors.New("guardrails not configured: no detection engine")

// grpcEngine is the thin client over a remote GuardrailEngineService.
type grpcEngine struct {
	client pb.GuardrailEngineServiceClient
}

// NewGRPCEngine wraps an established connection to an engine process.
func NewGRPCEngine(conn grpc.ClientConnInterface) Engine {
	return &grpcEngine{client: pb.NewGuardrailEngineServiceClient(conn)}
}

func (e *grpcEngine) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return e.client.Scan(ctx, req)
}
