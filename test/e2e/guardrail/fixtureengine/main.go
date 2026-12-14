// Command fixtureengine is a scripted GuardrailEngineService for the data
// guardrail e2e lane (scripts/guardrail-data-e2e.sh). It is test-only: it is
// never built into a shipped binary, and it detects nothing. It flags the
// literal markers listed in a fixture file, so the lane can state exactly
// what is "sensitive" and check that the CLI redacts it, gates it and
// attests it.
//
// Flags:
//
//	--listen   unix://<absolute path> the engine listens on (required)
//	--marks    fixture file: a JSON array of {literal, kind, type}
//	--kinds    kinds this engine supports, comma list of pii,secret (default: both)
//	--gap-all  report every unit as a coverage gap, with no findings
//	--id       engine_id reported on every answer
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type mark struct {
	Literal string `json:"literal"`
	Kind    string `json:"kind"`
	Type    string `json:"type"`
}

type fixtureEngine struct {
	pb.UnimplementedGuardrailEngineServiceServer
	marks   []markEntry
	kinds   []pb.GuardrailKind
	gapAll  bool
	engID   string
	engVers string
}

type markEntry struct {
	literal string
	kind    pb.GuardrailKind
	typ     string
}

func parseKind(s string) (pb.GuardrailKind, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pii":
		return pb.GuardrailKind_GUARDRAIL_KIND_PII, nil
	case "secret":
		return pb.GuardrailKind_GUARDRAIL_KIND_SECRET, nil
	}
	return pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED, fmt.Errorf("unknown kind %q (want pii or secret)", s)
}

func (e *fixtureEngine) Scan(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	want := req.GetKinds()
	if len(want) == 0 {
		want = e.kinds
	}
	for _, k := range want {
		if !slices.Contains(e.kinds, k) {
			return nil, status.Errorf(codes.FailedPrecondition, "fixture engine does not support kind %s", k)
		}
	}
	resp := &pb.GuardrailScanResponse{EngineId: e.engID, EngineVersion: e.engVers}
	for _, u := range req.GetUnits() {
		if e.gapAll {
			resp.Gaps = append(resp.Gaps, &pb.GuardrailScanGap{UnitId: u.GetUnitId(), Detail: "fixture: gap-all"})
			continue
		}
		text := u.GetText()
		for _, m := range e.marks {
			if !slices.Contains(want, m.kind) {
				continue
			}
			for off := 0; ; {
				i := strings.Index(text[off:], m.literal)
				if i < 0 {
					break
				}
				start := off + i
				// Offsets are code points by contract (guardrail.proto).
				cpStart, err := toInt32(utf8.RuneCountInString(text[:start]))
				if err != nil {
					return nil, status.Errorf(codes.OutOfRange, "unit %s: %v", u.GetUnitId(), err)
				}
				cpLen, err := toInt32(utf8.RuneCountInString(m.literal))
				if err != nil {
					return nil, status.Errorf(codes.OutOfRange, "marker %q: %v", m.literal, err)
				}
				resp.Findings = append(resp.Findings, &pb.GuardrailFinding{
					UnitId:     u.GetUnitId(),
					Start:      cpStart,
					End:        cpStart + cpLen,
					Kind:       m.kind,
					Type:       m.typ,
					Confidence: 1,
				})
				off = start + len(m.literal)
			}
		}
	}
	return resp, nil
}

// toInt32 converts a length or offset to the proto's int32 without wrapping.
func toInt32(n int) (int32, error) {
	if n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("offset %d does not fit in int32", n)
	}
	return int32(n), nil
}

func main() {
	listen := flag.String("listen", "", "unix://<absolute path> to listen on (required)")
	marksPath := flag.String("marks", "", "fixture file: JSON array of {literal, kind, type} (required)")
	kindsFlag := flag.String("kinds", "pii,secret", "kinds this engine supports: comma list of pii,secret")
	gapAll := flag.Bool("gap-all", false, "report every unit as a coverage gap")
	id := flag.String("id", "fixture-engine", "engine_id reported on every answer")
	flag.Parse()

	if !strings.HasPrefix(*listen, "unix://") || !strings.HasPrefix(strings.TrimPrefix(*listen, "unix://"), "/") {
		log.Fatal("--listen must be unix://<absolute path>")
	}
	if *marksPath == "" {
		log.Fatal("--marks is required")
	}

	raw, err := os.ReadFile(*marksPath)
	if err != nil {
		log.Fatal(err)
	}
	var ms []mark
	if err := json.Unmarshal(raw, &ms); err != nil {
		log.Fatalf("--marks %s: %v", *marksPath, err)
	}
	e := &fixtureEngine{gapAll: *gapAll, engID: *id, engVers: "fixture@1"}
	for _, m := range ms {
		k, err := parseKind(strings.TrimPrefix(strings.ToLower(m.Kind), "guardrail_kind_"))
		if err != nil {
			log.Fatalf("--marks: %v", err)
		}
		if m.Literal == "" {
			log.Fatalf("--marks %s: empty literal (an empty marker matches everywhere)", *marksPath)
		}
		e.marks = append(e.marks, markEntry{literal: m.Literal, kind: k, typ: m.Type})
	}
	for _, s := range strings.Split(*kindsFlag, ",") {
		k, err := parseKind(s)
		if err != nil {
			log.Fatalf("--kinds: %v", err)
		}
		e.kinds = append(e.kinds, k)
	}

	sock := strings.TrimPrefix(*listen, "unix://")
	_ = os.Remove(sock)
	lis, err := net.Listen("unix", sock)
	if err != nil {
		log.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterGuardrailEngineServiceServer(srv, e)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		srv.GracefulStop()
	}()
	fmt.Fprintf(os.Stderr, "fixture engine %s listening on %s\n", *id, sock)
	if err := srv.Serve(lis); err != nil {
		log.Fatal(err)
	}
}
