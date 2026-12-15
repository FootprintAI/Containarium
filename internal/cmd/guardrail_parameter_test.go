package cmd

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A parameter is a number that carries a customer's logic: a threshold, a rate,
// a limit. PARAMETER is a kind like PII, with two differences this test pins:
// it is opt-in (the default policy does not scan for it), and a policy that
// names it redacts it into the vault like PII, so the data owner can restore it.
func TestGuardrail_ParameterKindIsRedactedVaultedAndAttested(t *testing.T) {
	pii, param := pb.GuardrailKind_GUARDRAIL_KIND_PII, pb.GuardrailKind_GUARDRAIL_KIND_PARAMETER
	addr := serveEngine(t, &guardrailtest.Engine{Marks: []guardrailtest.Mark{
		{Literal: "0.73", Kind: param, Type: "NUMERIC_LITERAL"},
		{Literal: "1000000.00", Kind: param, Type: "NUMERIC_STRING"},
		{Literal: "ann@example.com", Kind: pii, Type: "EMAIL"},
	}})
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	src := "if (score > 0.73) { t = new BigDecimal(\"1000000.00\"); } // ann@example.com\n"
	must(t, os.WriteFile(filepath.Join(in, "Calc.java"), []byte(src), 0o644))
	keys := filepath.Join(work, "k")
	policy := filepath.Join(work, "policy.json")
	must(t, os.WriteFile(policy, []byte(`{"rules":[`+
		`{"kind":"GUARDRAIL_KIND_PII","action":"GUARDRAIL_ACTION_REDACT"},`+
		`{"kind":"GUARDRAIL_KIND_SECRET","action":"GUARDRAIL_ACTION_ALLOW"},`+
		`{"kind":"GUARDRAIL_KIND_PARAMETER","action":"GUARDRAIL_ACTION_REDACT"}]}`), 0o644))
	if _, err := runGuardrail(t, "keygen", "--out", keys); err != nil {
		t.Fatal(err)
	}

	// scan --kind parameter reports offsets and types, never the text.
	o, err := runGuardrail(t, "scan", in, "--engine", addr, "--kind", "parameter", "--json")
	if err != nil {
		t.Fatalf("scan --kind parameter: %v\n%s", err, o)
	}
	if !strings.Contains(o, "GUARDRAIL_KIND_PARAMETER") || strings.Contains(o, "0.73") {
		t.Errorf("scan must report PARAMETER findings without the text:\n%s", o)
	}

	out := filepath.Join(work, "clean")
	o, err = runGuardrail(t, "apply", in, "--out", out, "--engine", addr, "--policy", policy, "--sign-key", keys+".key")
	if err != nil {
		t.Fatalf("apply with a PARAMETER rule: %v\n%s", err, o)
	}
	clean, _ := os.ReadFile(filepath.Join(out, "Calc.java"))
	if strings.Contains(string(clean), "0.73") || strings.Contains(string(clean), "1000000.00") || strings.Contains(string(clean), "ann@example.com") {
		t.Errorf("a parameter or PII value survived redaction:\n%s", clean)
	}
	// A placeholder is named by the engine's type, not by the kind.
	if strings.Count(string(clean), "[[NUMERIC_") != 2 {
		t.Errorf("want two parameter placeholders:\n%s", clean)
	}
	vault, _ := os.ReadFile(out + ".vault.json")
	if !strings.Contains(string(vault), "0.73") || !strings.Contains(string(vault), "1000000.00") {
		t.Errorf("parameters must be vaulted so the owner can restore them:\n%s", vault)
	}
	att, _ := os.ReadFile(out + ".attestation.json")
	if !strings.Contains(string(att), `"GUARDRAIL_KIND_PARAMETER"`) {
		t.Errorf("attestation kinds_scanned must include PARAMETER:\n%s", att)
	}
	if o, err := runGuardrail(t, "verify", out, "--attestation", out+".attestation.json", "--public-key", keys+".pub", "--require-kind", "pii,parameter"); err != nil {
		t.Fatalf("verify requiring parameter must pass: %v\n%s", err, o)
	}

	// Opt-in: the default policy does not scan for parameters, and a consumer
	// that requires them is refused by name.
	defOut := filepath.Join(work, "clean-default")
	if o, err := runGuardrail(t, "apply", in, "--out", defOut, "--engine", addr, "--sign-key", keys+".key"); err != nil {
		t.Fatalf("apply with the default policy: %v\n%s", err, o)
	}
	left, _ := os.ReadFile(filepath.Join(defOut, "Calc.java"))
	if !strings.Contains(string(left), "0.73") || strings.Contains(string(left), "[[NUMERIC_") {
		t.Errorf("the default policy must leave parameters alone:\n%s", left)
	}
	_, err = runGuardrail(t, "verify", defOut, "--attestation", defOut+".attestation.json", "--public-key", keys+".pub", "--require-kind", "parameter")
	if err == nil || !strings.Contains(err.Error(), "PARAMETER") {
		t.Errorf("verify requiring parameter on a default-policy attestation must be refused naming PARAMETER, got %v", err)
	}
}

// noParameterEngine is an engine that, like a detector that cannot find
// parameters, refuses a request naming PARAMETER with FAILED_PRECONDITION and
// otherwise defers to the scripted test engine.
type noParameterEngine struct {
	pb.UnimplementedGuardrailEngineServiceServer
}

func (noParameterEngine) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	for _, k := range req.GetKinds() {
		if k == pb.GuardrailKind_GUARDRAIL_KIND_PARAMETER {
			return nil, status.Error(codes.FailedPrecondition, "kind PARAMETER is not enabled on this engine")
		}
	}
	return cmdTestEngine().Scan(ctx, req)
}

func serveNoParameterEngine(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterGuardrailEngineServiceServer(srv, noParameterEngine{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

// An engine that cannot find parameters fails the run closed: nothing is
// written and no attestation claims PARAMETER was scanned.
func TestGuardrail_ParameterFailsClosedOnAnEngineThatCannotFindThem(t *testing.T) {
	addr := serveNoParameterEngine(t)
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "Calc.java"), []byte("if (score > 0.73) {}\n"), 0o644))
	policy := filepath.Join(work, "policy.json")
	must(t, os.WriteFile(policy, []byte(`{"rules":[`+
		`{"kind":"GUARDRAIL_KIND_PII","action":"GUARDRAIL_ACTION_REDACT"},`+
		`{"kind":"GUARDRAIL_KIND_SECRET","action":"GUARDRAIL_ACTION_ALLOW"},`+
		`{"kind":"GUARDRAIL_KIND_PARAMETER","action":"GUARDRAIL_ACTION_REDACT"}]}`), 0o644))
	out := filepath.Join(work, "clean")

	o, err := runGuardrail(t, "apply", in, "--out", out, "--engine", addr, "--policy", policy)
	if err == nil || !strings.Contains(err.Error(), "FailedPrecondition") {
		t.Fatalf("apply must fail closed when the engine cannot find parameters; got err=%v\n%s", err, o)
	}
	if _, err := os.Stat(out + ".attestation.json"); err == nil {
		t.Error("no attestation may be written when the engine could not cover the policy")
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("no redacted output may be written when the engine could not cover the policy")
	}
}

// parameter is a dataset kind: the text-redaction command still takes pii and
// secret only, and the dataset commands read the name case-insensitively.
func TestGuardrail_ParameterKindIsDatasetOnly(t *testing.T) {
	addr := serveEngine(t, &guardrailtest.Engine{Marks: []guardrailtest.Mark{
		{Literal: "0.73", Kind: pb.GuardrailKind_GUARDRAIL_KIND_PARAMETER, Type: "NUMERIC_LITERAL"},
	}})
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "Calc.java"), []byte("if (score > 0.73) {}\n"), 0o644))
	text := filepath.Join(work, "note.txt")
	must(t, os.WriteFile(text, []byte("limit 0.73\n"), 0o644))

	_, err := runGuardrail(t, "redact", text, "--engine", addr, "--kind", "parameter")
	if err == nil || !strings.Contains(err.Error(), "want pii or secret") {
		t.Errorf("guardrail redact must still reject --kind parameter, got %v", err)
	}
	if o, err := runGuardrail(t, "scan", in, "--engine", addr, "--kind", " Parameter ", "--json"); err != nil || !strings.Contains(o, "GUARDRAIL_KIND_PARAMETER") {
		t.Errorf("scan must read the kind case-insensitively and trimmed: err=%v\n%s", err, o)
	}
	if _, err := runGuardrail(t, "scan", in, "--engine", addr, "--kind", "bogus"); err == nil || !strings.Contains(err.Error(), "want pii, secret or parameter") {
		t.Errorf("an unknown scan kind must be rejected naming all three, got %v", err)
	}
}
