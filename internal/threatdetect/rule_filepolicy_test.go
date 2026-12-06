package threatdetect

import (
	"strings"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var fpT0 = time.Unix(1_700_000_000, 0)

func fpMatch(container, path, op, decision string, at time.Time) FilePolicyEvent {
	return FilePolicyEvent{Container: container, TenantID: "tenant-" + container, At: at, PID: 4242,
		Comm: "cat", PolicyPath: path, Op: op, Decision: decision}
}

func TestFilePolicyMatchRule_ID(t *testing.T) {
	if got := NewFilePolicyMatchRule().ID(); got != pb.ThreatRuleId_THREAT_RULE_ID_FILE_POLICY_MATCH {
		t.Errorf("ID() = %v", got)
	}
}

// A listed open in LOG_ONLY produces one finding (#4014 acceptance).
func TestFilePolicyMatchRule_OneFindingForALoggedOpen(t *testing.T) {
	r := NewFilePolicyMatchRule()
	got := r.OnFilePolicy(RuleContext{}, fpMatch("box-a", "/home/u/.ssh/id_ed25519", "open", "logged", fpT0))
	if len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	f := got[0]
	if f.Rule != pb.ThreatRuleId_THREAT_RULE_ID_FILE_POLICY_MATCH || f.Severity != pb.ThreatSeverity_THREAT_SEVERITY_MEDIUM {
		t.Errorf("rule/severity = %v/%v", f.Rule, f.Severity)
	}
	if f.TenantID != "tenant-box-a" || f.Container != "box-a" {
		t.Errorf("attribution = %q/%q", f.TenantID, f.Container)
	}
	if f.Subject != "container:box-a:/home/u/.ssh/id_ed25519:open:logged" {
		t.Errorf("subject = %q", f.Subject)
	}
	want := FilePolicyMatchEvidence{Op: "open", Decision: "logged", PolicyPath: "/home/u/.ssh/id_ed25519", PID: 4242, Comm: "cat"}
	if len(f.Evidence.FilePolicyMatches) != 1 || f.Evidence.FilePolicyMatches[0] != want {
		t.Errorf("evidence = %+v, want %+v", f.Evidence.FilePolicyMatches, want)
	}
}

// Repeated opens inside the quiet period produce none; after it, one again.
func TestFilePolicyMatchRule_QuietPeriod(t *testing.T) {
	r := NewFilePolicyMatchRule()
	ev := fpMatch("box-a", "/k", "open", "logged", fpT0)
	if len(r.OnFilePolicy(RuleContext{}, ev)) != 1 {
		t.Fatal("first match not reported")
	}
	for i := 1; i <= 4; i++ { // the quiet period is 5m: 4m is inside it
		ev.At = fpT0.Add(time.Duration(i) * time.Minute)
		if got := r.OnFilePolicy(RuleContext{}, ev); len(got) != 0 {
			t.Fatalf("repeat %d inside the quiet period reported", i)
		}
	}
	ev.At = fpT0.Add(filePolicyMatchQuiet + time.Second)
	if len(r.OnFilePolicy(RuleContext{}, ev)) != 1 {
		t.Fatal("not reported again after the quiet period")
	}
}

// A refused open and a recorded one are different findings, as are different
// boxes, paths and operations: one must not hide another.
func TestFilePolicyMatchRule_SeriesAreIndependent(t *testing.T) {
	r := NewFilePolicyMatchRule()
	base := fpMatch("box-a", "/k", "open", "logged", fpT0)
	variants := []FilePolicyEvent{
		base,
		fpMatch("box-a", "/k", "open", "denied", fpT0),
		fpMatch("box-a", "/k", "exec", "logged", fpT0),
		fpMatch("box-a", "/other", "open", "logged", fpT0),
		fpMatch("box-b", "/k", "open", "logged", fpT0),
	}
	for i, ev := range variants {
		if got := r.OnFilePolicy(RuleContext{}, ev); len(got) != 1 {
			t.Errorf("variant %d: %d findings, want 1", i, len(got))
		}
	}
}

// comm is the caller's own choice (the tenant has root in its box), and the
// subject uses ':' as its separator: neither may carry control bytes or the
// separator into a finding.
func TestFilePolicyMatchRule_SanitizesTenantControlledText(t *testing.T) {
	r := NewFilePolicyMatchRule()
	ev := fpMatch("box-a", "/k", "open", "logged", fpT0)
	ev.Comm = "x\x1b[2J\nevil:comm"
	got := r.OnFilePolicy(RuleContext{}, ev)
	if len(got) != 1 {
		t.Fatal("no finding")
	}
	c := got[0].Evidence.FilePolicyMatches[0].Comm
	if strings.ContainsAny(c, "\x1b\n:") {
		t.Fatalf("comm kept control bytes or the separator: %q", c)
	}
}

func TestFilePolicyMatchRule_SuppressionTableIsBounded(t *testing.T) {
	r := NewFilePolicyMatchRule()
	for i := 0; i < filePolicyMatchMaxSeen*2; i++ {
		r.OnFilePolicy(RuleContext{}, fpMatch("box-a", "/k"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+time.Duration(i).String(), "open", "logged", fpT0))
	}
	if n := r.seenLen(); n > filePolicyMatchMaxSeen {
		t.Fatalf("table grew to %d, bound is %d", n, filePolicyMatchMaxSeen)
	}
}

func TestFilePolicyMatchEvidenceToProto(t *testing.T) {
	got := FilePolicyMatchEvidence{Op: "exec", Decision: "denied", PolicyPath: "/usr/bin/nc", PID: 7, Comm: "nc"}.ToProto()
	if got.GetOp() != pb.FilePolicyOp_FILE_POLICY_OP_EXEC || got.GetDecision() != pb.FilePolicyDecision_FILE_POLICY_DECISION_DENIED ||
		got.GetPolicyPath() != "/usr/bin/nc" || got.GetPid() != 7 || got.GetComm() != "nc" {
		t.Fatalf("proto = %v", got)
	}
}

// Evidence travels through the store's JSON column, the cap, the merge of a
// re-fire and the clone: the new kind must survive each.
func TestEvidenceCarriesFilePolicyMatches(t *testing.T) {
	m := FilePolicyMatchEvidence{Op: "open", Decision: "logged", PolicyPath: "/k", PID: 1, Comm: "cat"}
	e := Evidence{FilePolicyMatches: []FilePolicyMatchEvidence{m}}
	if got := e.merged(Evidence{FilePolicyMatches: []FilePolicyMatchEvidence{m}}); len(got.FilePolicyMatches) != 2 {
		t.Errorf("merged = %d, want 2", len(got.FilePolicyMatches))
	}
	many := Evidence{}
	for i := 0; i < EvidenceCap+10; i++ {
		many.FilePolicyMatches = append(many.FilePolicyMatches, m)
	}
	if got := many.Capped(); len(got.FilePolicyMatches) != EvidenceCap {
		t.Errorf("capped = %d, want %d", len(got.FilePolicyMatches), EvidenceCap)
	}
}
