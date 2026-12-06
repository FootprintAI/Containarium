package modelgateway

import (
	"context"
	"errors"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3951 slice 2: the gateway remembers which engine last answered an inbound scan, so `guardrail status` can name
// it. Only an engine that answered counts: a failed scan, and the gateway's own baseline scan, name none.
func TestInboundEngineSeen_IsTheEngineThatLastAnswered(t *testing.T) {
	h := newInboundHarness(t, "anthropic", jsonUpstream(anthropicText("hello")), nil)
	if got := h.gw.InboundEngineSeen(); got != (EngineSeen{}) {
		t.Fatalf("before any scan: %+v, want none", got)
	}

	h.engine.resp = &pb.GuardrailScanResponse{EngineId: "ext", EngineVersion: "v2"}
	h.call(`{"model":"m"}`)
	first := h.gw.InboundEngineSeen()
	if first.ID != "ext" || first.Version != "v2" || first.At.IsZero() {
		t.Fatalf("after a clean scan: %+v, want ext v2 with a time", first)
	}

	// A scan that fails is not an answer: the earlier one stays.
	h.engine.mu.Lock()
	h.engine.err = errors.New("down")
	h.engine.mu.Unlock()
	h.call(`{"model":"m"}`)
	if got := h.gw.InboundEngineSeen(); got != first {
		t.Fatalf("after a failed scan: %+v, want %+v unchanged", got, first)
	}

	// A different engine answering replaces it.
	h.engine.mu.Lock()
	h.engine.err = nil
	h.engine.resp = &pb.GuardrailScanResponse{EngineId: "other", EngineVersion: "v9"}
	h.engine.mu.Unlock()
	h.call(`{"model":"m"}`)
	if got := h.gw.InboundEngineSeen(); got.ID != "other" || got.Version != "v9" || got.At.Before(first.At) {
		t.Fatalf("after another engine answered: %+v, want other v9", got)
	}
}

// An engine that answered with no id names none, and a blocked response still counts as an answer.
func TestInboundEngineSeen_CountsABlockingAnswerNotAnEmptyOne(t *testing.T) {
	h := newInboundHarness(t, "anthropic", jsonUpstream(anthropicText(injectionText)), nil)
	h.call(`{"model":"m"}`) // the default test engine answers and blocks
	if got := h.gw.InboundEngineSeen(); got.ID == "" || got.At.IsZero() {
		t.Fatalf("a blocking answer should name its engine, got %+v", got)
	}

	h2 := newInboundHarness(t, "anthropic", jsonUpstream(anthropicText("hello")), nil)
	h2.engine.resp = &pb.GuardrailScanResponse{} // answered, but names no engine
	h2.call(`{"model":"m"}`)
	if got := h2.gw.InboundEngineSeen(); got != (EngineSeen{}) {
		t.Fatalf("an unnamed answer: %+v, want none", got)
	}
}

// bothEngine returns a response and an error together, which a client library may do.
type bothEngine struct{}

func (bothEngine) Scan(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return &pb.GuardrailScanResponse{EngineId: "ext", EngineVersion: "v2"}, errors.New("down")
}

// A scan that failed names no engine, even when the engine handed back a response next to its error.
func TestInboundEngineSeen_AFailedScanNamesNoEngine(t *testing.T) {
	h := newInboundHarness(t, "anthropic", jsonUpstream(anthropicText("hello")), func(c *Config) { c.InboundEngine = bothEngine{} })
	h.call(`{"model":"m"}`)
	if got := h.gw.InboundEngineSeen(); got != (EngineSeen{}) {
		t.Fatalf("a failed scan: %+v, want none", got)
	}
}

// The gateway's own baseline scan is not an engine: it is never reported as one, whether it blocks or passes.
func TestInboundEngineSeen_TheBaselineScanIsNeverAnEngine(t *testing.T) {
	for name, body := range map[string]string{
		"a block": anthropicText("your key:\n" + fakeKeyBody),
		"a pass":  anthropicText("hello"),
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newBaselineModeHarness(t, "anthropic", jsonUpstream(body), modeBlock, nil)
			h.engine.resp = &pb.GuardrailScanResponse{EngineId: "ext", EngineVersion: "v2"}
			h.call(`{"model":"m"}`)
			if h.engine.Calls() != 0 {
				t.Fatalf("the baseline scan must not call the engine")
			}
			if got := h.gw.InboundEngineSeen(); got != (EngineSeen{}) {
				t.Fatalf("after a baseline scan: %+v, want none", got)
			}
		})
	}
}

// A streamed response is scanned through the same path as a JSON one and names its engine the same way.
func TestInboundEngineSeen_AStreamedResponseNamesItsEngine(t *testing.T) {
	h := newInboundHarness(t, "anthropic", sseUpstream(anthropicTextStream("hel", "lo")), nil)
	h.engine.resp = &pb.GuardrailScanResponse{EngineId: "ext", EngineVersion: "v2"}
	h.call(`{"model":"m","stream":true}`)
	if got := h.gw.InboundEngineSeen(); got.ID != "ext" || got.Version != "v2" || got.At.IsZero() {
		t.Fatalf("after a streamed scan: %+v, want ext v2", got)
	}
}
