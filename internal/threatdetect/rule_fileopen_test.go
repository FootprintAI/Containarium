package threatdetect

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var foT0 = time.Unix(1_700_000_000, 0)

func fileOpen(container, comm, parent, name, access string, at time.Time) FileOpenEvent {
	return FileOpenEvent{Container: container, TenantID: "tenant-" + container, At: at, PID: 4242, UID: 1000,
		Comm: comm, Parent: parent, Name: name, Access: access}
}

func TestSensitiveFileOpenRule_ID(t *testing.T) {
	if got := NewSensitiveFileOpenRule().ID(); got != pb.ThreatRuleId_THREAT_RULE_ID_SENSITIVE_FILE_OPEN {
		t.Errorf("ID() = %v", got)
	}
}

// Fails both ways (#3914 acceptance): a test open by a program that is not
// expected fires; the same file opened by the tool that normally does is quiet.
func TestSensitiveFileOpenRule_FiresOnUnexpectedOpener_QuietOnBaseline(t *testing.T) {
	r := NewSensitiveFileOpenRule()

	got := r.OnFileOpen(RuleContext{}, fileOpen("box-a", "cat", ".ssh", "id_rsa", "read", foT0))
	if len(got) != 1 {
		t.Fatalf("cat reading id_rsa: %d findings, want 1", len(got))
	}
	f := got[0]
	if f.Rule != pb.ThreatRuleId_THREAT_RULE_ID_SENSITIVE_FILE_OPEN || f.Severity != pb.ThreatSeverity_THREAT_SEVERITY_MEDIUM {
		t.Errorf("rule/severity = %v/%v, want SENSITIVE_FILE_OPEN/MEDIUM", f.Rule, f.Severity)
	}
	if f.TenantID != "tenant-box-a" || f.Container != "box-a" {
		t.Errorf("attribution = %q/%q", f.TenantID, f.Container)
	}
	if f.Subject != "container:box-a:.ssh/id_rsa:cat" {
		t.Errorf("subject = %q", f.Subject)
	}
	if len(f.Evidence.FileOpens) != 1 {
		t.Fatalf("evidence = %+v", f.Evidence)
	}
	want := FileOpenEvidence{PID: 4242, UID: 1000, Comm: "cat", Name: "id_rsa", Parent: ".ssh", Access: "read"}
	if f.Evidence.FileOpens[0] != want {
		t.Errorf("evidence = %+v, want %+v", f.Evidence.FileOpens[0], want)
	}

	if got := r.OnFileOpen(RuleContext{}, fileOpen("box-a", "ssh", ".ssh", "id_rsa", "read", foT0)); len(got) != 0 {
		t.Fatalf("ssh reading id_rsa (baseline): %d findings, want 0: %+v", len(got), got)
	}
}

// Every name the kernel program watches by default has an allowlist, so a new
// default name cannot silently have none (which would flag every opener).
func TestSensitiveFileOpenRule_EveryDefaultNameHasABaseline(t *testing.T) {
	r := NewSensitiveFileOpenRule()
	for _, s := range netbpf.DefaultSensitiveNames {
		key := s.Parent + "/" + s.Name
		if len(sensitiveFileOpenBaseline[key]) == 0 {
			t.Errorf("%s has no allowlist entry", key)
			continue
		}
		// The first listed program is quiet; an arbitrary one fires.
		ok := strings.TrimSuffix(sensitiveFileOpenBaseline[key][0], "*")
		if got := r.OnFileOpen(RuleContext{}, fileOpen("b", ok, s.Parent, s.Name, "read", foT0)); len(got) != 0 {
			t.Errorf("%s by %q (its baseline) fired", key, ok)
		}
		if got := r.OnFileOpen(RuleContext{}, fileOpen("b", "cat", s.Parent, s.Name, "read", foT0)); len(got) != 1 {
			t.Errorf("%s by cat: %d findings, want 1", key, len(got))
		}
	}
}

// An allowlist is per file: ssh is expected on a key, not on /etc/shadow, and
// kubectl is expected on a kubeconfig, not on a key.
func TestSensitiveFileOpenRule_AllowlistIsPerFile(t *testing.T) {
	r := NewSensitiveFileOpenRule()
	cases := []struct {
		comm, parent, name string
		want               int
	}{
		{"ssh", ".ssh", "id_ed25519", 0},
		{"ssh", "etc", "shadow", 1},
		{"kubectl", ".kube", "config", 0},
		{"kubectl", ".ssh", "id_rsa", 1},
		{"sshd", "etc", "shadow", 0},
		{"sshd", ".aws", "credentials", 1},
		{"docker-credent", ".docker", "config.json", 0}, // a 15-byte comm of docker-credential-*
		{"docker-credent", ".kube", "config", 1},
		{"gpg-agent", ".gnupg", "secring.gpg", 0},
		{"aws", ".aws", "credentials", 0},
		{"python3", ".aws", "credentials", 1},
	}
	for _, c := range cases {
		if got := r.OnFileOpen(RuleContext{}, fileOpen("b", c.comm, c.parent, c.name, "read", foT0)); len(got) != c.want {
			t.Errorf("%s opening %s/%s: %d findings, want %d", c.comm, c.parent, c.name, len(got), c.want)
		}
	}
}

// A name the rule has no baseline for still fires: the kernel only emits
// sensitive names, so "nobody is expected" is the safe reading.
func TestSensitiveFileOpenRule_UnknownNameFires(t *testing.T) {
	r := NewSensitiveFileOpenRule()
	if got := r.OnFileOpen(RuleContext{}, fileOpen("b", "ssh", ".newdir", "secret", "read", foT0)); len(got) != 1 {
		t.Fatalf("unknown name: %d findings, want 1", len(got))
	}
}

// comm is the opening process's own choice, so it cannot reach the subject
// unescaped: control bytes and non-ASCII become '?', and the subject's
// separator is not forgeable into a different container's key.
func TestSensitiveFileOpenRule_SubjectIsSanitized(t *testing.T) {
	r := NewSensitiveFileOpenRule()
	got := r.OnFileOpen(RuleContext{}, fileOpen("box-a", "x\n:box-b\x1b[2J\xff", ".ssh", "id_rsa", "read", foT0))
	if len(got) != 1 {
		t.Fatalf("findings = %d", len(got))
	}
	s := got[0].Subject
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			t.Fatalf("subject %q holds a control or non-ASCII rune %q", s, c)
		}
	}
	if !strings.HasPrefix(s, "container:box-a:.ssh/id_rsa:") || strings.Count(s, ":") != 3 {
		t.Errorf("subject = %q, want exactly 3 separators and box-a's prefix", s)
	}
}

// A program looping on a key is reported once per window, not once per open;
// a different file, access mode, program or container is its own report, and
// the window ends.
func TestSensitiveFileOpenRule_RepeatsInTheWindowAreSuppressed(t *testing.T) {
	r := NewSensitiveFileOpenRule()
	n := func(ev FileOpenEvent) int { return len(r.OnFileOpen(RuleContext{}, ev)) }

	if n(fileOpen("b", "cat", ".ssh", "id_rsa", "read", foT0)) != 1 {
		t.Fatal("first open not reported")
	}
	for i := 1; i < 50; i++ {
		if n(fileOpen("b", "cat", ".ssh", "id_rsa", "read", foT0.Add(time.Duration(i)*time.Second))) != 0 {
			t.Fatalf("repeat %d inside the window was reported", i)
		}
	}
	distinct := []FileOpenEvent{
		fileOpen("b", "cat", ".ssh", "id_rsa", "write", foT0.Add(time.Second)),
		fileOpen("b", "cat", ".ssh", "id_ed25519", "read", foT0.Add(time.Second)),
		fileOpen("b", "less", ".ssh", "id_rsa", "read", foT0.Add(time.Second)),
		fileOpen("c", "cat", ".ssh", "id_rsa", "read", foT0.Add(time.Second)),
	}
	for _, ev := range distinct {
		if n(ev) != 1 {
			t.Errorf("distinct open %+v not reported", ev)
		}
	}
	if n(fileOpen("b", "cat", ".ssh", "id_rsa", "read", foT0.Add(sensitiveFileOpenQuiet+time.Second))) != 1 {
		t.Error("an open after the window was not reported again")
	}
}

// The suppression table is bounded: a flood of distinct openers cannot grow it
// without limit.
func TestSensitiveFileOpenRule_SeenTableIsBounded(t *testing.T) {
	r := NewSensitiveFileOpenRule()
	for i := 0; i < sensitiveFileOpenMaxSeen*3; i++ {
		r.OnFileOpen(RuleContext{}, fileOpen("b", "p"+string(rune('a'+i%26))+strings.Repeat("x", i%7), ".ssh", "id_rsa", "read", foT0.Add(time.Duration(i)*time.Millisecond)))
		r.OnFileOpen(RuleContext{}, fileOpen("box-"+strings.Repeat("n", i%50), "cat", ".ssh", "id_rsa", "read", foT0.Add(time.Duration(i)*time.Millisecond)))
	}
	if got := r.seenLen(); got > sensitiveFileOpenMaxSeen {
		t.Fatalf("suppression table holds %d entries, cap is %d", got, sensitiveFileOpenMaxSeen)
	}
}

func TestSensitiveFileOpenRule_OtherSignalsAreIgnored(t *testing.T) {
	r := NewSensitiveFileOpenRule()
	if r.OnFlows(RuleContext{}, []netbpf.FlowRecord{{}}) != nil || r.OnDeny(RuleContext{}, netbpf.DenyEvent{}) != nil || r.Sweep(RuleContext{}, foT0) != nil {
		t.Error("a file-open rule must ignore flows, denies and sweeps")
	}
}

// Through the engine: the finding reaches the sink for an unexpected opener and
// nothing reaches it for the baseline.
func TestSensitiveFileOpenRule_ThroughTheEngine(t *testing.T) {
	sink := &fakeSink{}
	e := NewEngine(sink, "b1", false, nil, func() time.Time { return foT0 })
	e.Register(NewSensitiveFileOpenRule())

	e.OnFileOpen(fileOpen("box-a", "ssh", ".ssh", "id_rsa", "read", foT0))
	if len(sink.calls()) != 0 {
		t.Fatalf("baseline open produced %d upserts", len(sink.calls()))
	}
	e.OnFileOpen(fileOpen("box-a", "cat", ".ssh", "id_rsa", "read", foT0))
	calls := sink.calls()
	if len(calls) != 1 {
		t.Fatalf("unexpected open produced %d upserts, want 1", len(calls))
	}
	f := calls[0]
	if f.Rule != pb.ThreatRuleId_THREAT_RULE_ID_SENSITIVE_FILE_OPEN || f.TenantID != "tenant-box-a" || f.BackendID != "b1" || len(f.Evidence.FileOpens) != 1 {
		t.Errorf("upserted finding = %+v", f)
	}
}

// A rule that does not implement FileOpenConsumer never sees a file open, and a
// panicking consumer is recovered like the other paths.
type panickyFileOpenRule struct{ *CrossTenantFlowRule }

func (panickyFileOpenRule) ID() pb.ThreatRuleId {
	return pb.ThreatRuleId_THREAT_RULE_ID_SENSITIVE_FILE_OPEN
}
func (panickyFileOpenRule) OnFileOpen(RuleContext, FileOpenEvent) []RawFinding {
	panic("boom")
}

func TestEngine_OnFileOpen_RecoversAPanickingRule(t *testing.T) {
	sink := &fakeSink{}
	e := NewEngine(sink, "b1", false, nil, nil)
	e.Register(panickyFileOpenRule{NewCrossTenantFlowRule()})
	e.Register(NewCrossTenantFlowRule()) // not a FileOpenConsumer: must not be called
	e.OnFileOpen(fileOpen("b", "cat", ".ssh", "id_rsa", "read", foT0))
	if len(sink.calls()) != 0 {
		t.Fatal("a panicking rule produced a finding")
	}
}

func TestFileOpenEvidence_ProtoAndPersistence(t *testing.T) {
	ev := FileOpenEvidence{PID: 7, UID: 1000, Comm: "cat", Name: "id_rsa", Parent: ".ssh", Access: "read-write"}
	p := ev.ToProto()
	if p.GetPid() != 7 || p.GetUid() != 1000 || p.GetComm() != "cat" || p.GetName() != "id_rsa" || p.GetParent() != ".ssh" ||
		p.GetAccess() != pb.FileOpenAccess_FILE_OPEN_ACCESS_READ_WRITE {
		t.Errorf("proto = %+v", p)
	}
	for in, want := range map[string]pb.FileOpenAccess{
		"read": pb.FileOpenAccess_FILE_OPEN_ACCESS_READ, "write": pb.FileOpenAccess_FILE_OPEN_ACCESS_WRITE,
		"": pb.FileOpenAccess_FILE_OPEN_ACCESS_UNSPECIFIED, "unknown": pb.FileOpenAccess_FILE_OPEN_ACCESS_UNSPECIFIED,
	} {
		if got := (FileOpenEvidence{Access: in}).ToProto().GetAccess(); got != want {
			t.Errorf("access %q -> %v, want %v", in, got, want)
		}
	}

	// The finding's wire form and its stored JSON carry the evidence.
	f := &Finding{Rule: pb.ThreatRuleId_THREAT_RULE_ID_SENSITIVE_FILE_OPEN, Evidence: Evidence{FileOpens: []FileOpenEvidence{ev}}}
	if got := f.ToProto().GetEvidence().GetFileOpens(); len(got) != 1 || got[0].GetComm() != "cat" {
		t.Errorf("finding proto file_opens = %+v", got)
	}
	b, err := json.Marshal(f.Evidence)
	if err != nil || !strings.Contains(string(b), `"file_opens":[{`) {
		t.Fatalf("stored json = %s, %v", b, err)
	}
	var back Evidence
	if err := json.Unmarshal(b, &back); err != nil || len(back.FileOpens) != 1 || back.FileOpens[0] != ev {
		t.Errorf("round trip = %+v, %v", back, err)
	}
}

func TestFileOpenEvidence_CappedMergedAndCloned(t *testing.T) {
	var many []FileOpenEvidence
	for i := 0; i < EvidenceCap+5; i++ {
		many = append(many, FileOpenEvidence{PID: uint32(i)}) // #nosec G115 -- small test counter
	}
	capped := Evidence{FileOpens: many}.Capped()
	if len(capped.FileOpens) != EvidenceCap || capped.FileOpens[len(capped.FileOpens)-1].PID != uint32(EvidenceCap+4) { // #nosec G115
		t.Errorf("capped = %d entries, last pid %d", len(capped.FileOpens), capped.FileOpens[len(capped.FileOpens)-1].PID)
	}
	m := Evidence{FileOpens: []FileOpenEvidence{{PID: 1}}}.merged(Evidence{FileOpens: []FileOpenEvidence{{PID: 2}}})
	if len(m.FileOpens) != 2 || m.FileOpens[0].PID != 1 || m.FileOpens[1].PID != 2 {
		t.Errorf("merged = %+v", m.FileOpens)
	}
	f := &Finding{Evidence: Evidence{FileOpens: []FileOpenEvidence{{PID: 1}}}}
	c := f.clone()
	c.Evidence.FileOpens[0].PID = 99
	if f.Evidence.FileOpens[0].PID != 1 {
		t.Error("clone shares the file-open evidence slice with the original")
	}
}

// Record-only: the rule is not one the process responder can act on, and it
// never kills (a script reading a credentials file is often legitimate).
func TestSensitiveFileOpenRule_IsRecordOnly(t *testing.T) {
	id := NewSensitiveFileOpenRule().ID()
	if RespondsTo(id) || KillsProcess(id) {
		t.Fatalf("%v must stay record-only (RespondsTo=%v KillsProcess=%v)", id, RespondsTo(id), KillsProcess(id))
	}
}
