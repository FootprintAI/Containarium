package modelgateway

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Baseline response scan (#2736, slice A of #2575; reworked by #3955). When
// the policy store answers "not configured" the response is scanned through
// the configured inbound engine under guardrail.BaselinePolicy, log-only.
// Unlike the admin-policy hold in inboundRequest.enforce, nothing is held:
// the body is teed to the client as it arrives, and the copy is scanned after
// the proxy has finished writing it (on Close, in the background, so an engine
// round trip never delays the client), so a streamed response on a default
// install is not delayed. A detection is logged, counted and audited; it never
// blocks. With no engine configured nothing is scanned: the response is
// counted as unscanned and `guardrail status` says so.

// baselineRequest is one response under the baseline.
type baselineRequest struct {
	in  *inbound
	sub inboundSubject
}

// watch wraps the final response body. It runs as the last step of
// ModifyResponse, so it sees exactly the bytes the client is sent.
func (br *baselineRequest) watch(resp *http.Response) {
	if resp.Body == nil || resp.Body == http.NoBody {
		return
	}
	// Encoded bytes are opaque to the engine; count, never block. No engine
	// at all is the same: nothing can scan, and the count says so.
	if resp.Header.Get("Content-Encoding") != "" || br.in.engine == nil {
		br.in.baselineUnscanned.Add(1)
		return
	}
	resp.Body = &baselineTee{
		src: resp.Body, br: br, limit: br.in.limit,
		streaming: strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream"),
	}
}

// baselineTee passes reads through unchanged and keeps a bounded copy whose
// capacity never exceeds the limit. Past the limit the copy is dropped (the
// response still flows) and the response is counted as unscanned.
type baselineTee struct {
	src       io.ReadCloser
	br        *baselineRequest
	limit     int
	streaming bool
	buf       []byte
	over      bool
	once      sync.Once
}

func (t *baselineTee) Read(p []byte) (int, error) {
	n, err := t.src.Read(p)
	if n > 0 && !t.over {
		need := len(t.buf) + n
		switch {
		case need > t.limit:
			t.over, t.buf = true, nil
		case need > cap(t.buf):
			// Double like append, but never past the limit.
			grown := make([]byte, len(t.buf), min(max(2*cap(t.buf), need, 4096), t.limit))
			copy(grown, t.buf)
			t.buf = append(grown, p[:n]...)
		default:
			t.buf = append(t.buf, p[:n]...)
		}
	}
	return n, err
}

// Close is called by the proxy after the last byte was written to the
// client; the scan runs here, once.
func (t *baselineTee) Close() error {
	err := t.src.Close()
	t.once.Do(t.finish)
	return err
}

func (t *baselineTee) finish() {
	if t.over {
		t.br.in.baselineUnscanned.Add(1)
		return
	}
	if len(t.buf) == 0 {
		return
	}
	var units []*pb.GuardrailTextUnit
	if t.streaming {
		units = inboundUnitsSSE(t.buf)
	} else {
		units = inboundUnitsJSON(t.buf)
	}
	t.buf = nil
	in := t.br.in
	select {
	case in.scanSem <- struct{}{}:
	default:
		// Too many scans in flight: each holds a response copy.
		in.baselineUnscanned.Add(1)
		return
	}
	in.scans.Add(1)
	go func() {
		defer in.scans.Done()
		defer func() { <-in.scanSem }()
		in.scanBaselineLog(t.br.sub, units)
	}()
}

// scanBaselineLog runs the engine over a delivered response and records what
// it found. A failed or gapped scan is counted as unscanned, never as clean.
func (in *inbound) scanBaselineLog(sub inboundSubject, units []*pb.GuardrailTextUnit) {
	for _, u := range units {
		if !utf8.ValidString(u.GetText()) {
			in.baselineUnscanned.Add(1)
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), in.timeout)
	defer cancel()
	resp, err := in.engine.Scan(ctx, &pb.GuardrailScanRequest{Units: units, Kinds: guardrail.BaselineKinds, TenantId: sub.tenant})
	if err != nil || resp == nil || len(resp.GetGaps()) > 0 {
		in.baselineUnscanned.Add(1)
		if err != nil {
			in.logger.Printf("model-gateway: INBOUND-BASELINE scan failed (response delivered, counted unscanned): %v", err)
		}
		return
	}
	in.noteEngine(resp.GetEngineId(), resp.GetEngineVersion())
	for _, d := range guardrail.BaselineDetections(resp) {
		in.detect(sub, resp, d, guardrail.BaselineActionLog)
	}
}

// detect records one baseline detection: a log line (kind and counts only),
// the counter, and a queued audit entry that names the engine.
func (in *inbound) detect(sub inboundSubject, resp *pb.GuardrailScanResponse, d guardrail.BaselineDetection, action guardrail.BaselineAction) {
	in.logger.Printf("model-gateway: INBOUND-BASELINE tenant=%q skill=%q provider=%s model=%q kind=%s action=%s matches=%d engine=%q engine_version=%q",
		sub.tenant, sub.skill, sub.provider, sub.model, kindName(d.Kind), action, d.Matches, resp.GetEngineId(), resp.GetEngineVersion())
	in.mu.Lock()
	in.baselineHits[d.Kind]++
	in.mu.Unlock()
	in.enqueueAudit(auditJob{d: &InboundDetection{
		Tenant: sub.tenant, SkillID: sub.skill, Provider: sub.provider, Model: sub.model,
		EngineID: resp.GetEngineId(), EngineVersion: resp.GetEngineVersion(),
		Kind: d.Kind, Action: action, Matches: d.Matches,
	}})
}
