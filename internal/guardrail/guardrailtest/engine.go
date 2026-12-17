// Package guardrailtest is a scripted guardrail.Engine for tests (#3952).
//
// It detects nothing. A test states exactly what the engine reports: the
// literal strings it flags (Marks), a gap for every unit (GapAll), an error
// (Err), a scan that never answers (Hang), and the id and version it
// reports. Containarium carries no detection rules of its own; anything
// that needs findings in a test gets them from here, so the test says
// which text is "sensitive" instead of depending on a rule set.
//
// Never import this package outside _test.go files.
package guardrailtest

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardrail/unitid"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Defaults for a zero Engine.ID and Engine.Version.
const (
	DefaultID      = "guardrailtest"
	DefaultVersion = "scripted@1"
)

// Mark is one literal the engine flags wherever it occurs, as a finding of
// Kind and Type.
type Mark struct {
	Literal string
	Kind    pb.GuardrailKind
	Type    string
	// Confidence defaults to 1.
	Confidence float64
	// Replacement is the finding's replacement text, "" for none.
	Replacement string
}

// Engine is a scripted guardrail.Engine. The zero value supports every kind
// and finds nothing. Safe for concurrent use; set the fields before the
// first Scan.
type Engine struct {
	ID, Version string
	Marks       []Mark
	// Kinds is what the engine supports. A request for any other kind is
	// refused with FAILED_PRECONDITION, as the contract requires. nil
	// supports every kind.
	Kinds []pb.GuardrailKind
	// GapAll reports every unit as a gap, with no findings.
	GapAll bool
	// Err is returned by every Scan.
	Err error
	// Hang blocks every Scan until its context is done.
	Hang bool

	mu    sync.Mutex
	calls int
	last  *pb.GuardrailScanRequest
}

// Scan implements guardrail.Engine.
func (e *Engine) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	e.mu.Lock()
	e.calls++
	e.last = req
	e.mu.Unlock()
	if e.Hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if e.Err != nil {
		return nil, e.Err
	}
	want := map[pb.GuardrailKind]bool{}
	for _, k := range req.GetKinds() {
		if k == pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED {
			return nil, fmt.Errorf("guardrailtest: kind UNSPECIFIED is not scannable")
		}
		if !e.supports(k) {
			return nil, status.Errorf(codes.FailedPrecondition, "guardrailtest: kind %v is not supported by this engine", k)
		}
		want[k] = true
	}
	resp := &pb.GuardrailScanResponse{EngineId: e.ID, EngineVersion: e.Version}
	if resp.EngineId == "" {
		resp.EngineId = DefaultID
	}
	if resp.EngineVersion == "" {
		resp.EngineVersion = DefaultVersion
	}
	for _, u := range req.GetUnits() {
		if unitid.IsContextOnly(u.GetUnitId()) {
			// A reference or manifest unit is context only: no findings, and not a gap.
			continue
		}
		if e.GapAll {
			resp.Gaps = append(resp.Gaps, &pb.GuardrailScanGap{UnitId: u.GetUnitId(), Detail: "scripted gap"})
			continue
		}
		for _, m := range e.Marks {
			if m.Literal == "" || (len(want) > 0 && !want[m.Kind]) {
				continue
			}
			conf := m.Confidence
			if conf == 0 {
				conf = 1
			}
			resp.Findings = append(resp.Findings, find(u, m, conf)...)
		}
	}
	return resp, nil
}

func (e *Engine) supports(k pb.GuardrailKind) bool {
	if e.Kinds == nil {
		return true
	}
	for _, s := range e.Kinds {
		if s == k {
			return true
		}
	}
	return false
}

// find returns one finding per occurrence of m in u, offsets in code points.
func find(u *pb.GuardrailTextUnit, m Mark, conf float64) []*pb.GuardrailFinding {
	var out []*pb.GuardrailFinding
	text := u.GetText()
	for at := 0; ; {
		i := strings.Index(text[at:], m.Literal)
		if i < 0 {
			return out
		}
		start := at + i
		end := start + len(m.Literal)
		out = append(out, &pb.GuardrailFinding{
			UnitId:      u.GetUnitId(),
			Start:       int32(utf8.RuneCountInString(text[:start])), // #nosec G115 -- test fixtures are small
			End:         int32(utf8.RuneCountInString(text[:end])),   // #nosec G115 -- same
			Kind:        m.Kind,
			Type:        m.Type,
			Confidence:  conf,
			Replacement: m.Replacement,
		})
		at = end
	}
}

// Calls is how many times Scan was called.
func (e *Engine) Calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

// LastRequest is the request of the most recent Scan, nil before the first.
func (e *Engine) LastRequest() *pb.GuardrailScanRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.last
}
