package cmd

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// cmdTestEngine is the scripted engine the CLI tests scan with (#3952: the
// repository carries no detector). It flags exactly these synthetic values.
func cmdTestEngine() *guardrailtest.Engine {
	pii, secret := pb.GuardrailKind_GUARDRAIL_KIND_PII, pb.GuardrailKind_GUARDRAIL_KIND_SECRET
	return &guardrailtest.Engine{Marks: []guardrailtest.Mark{
		{Literal: "ann@example.com", Kind: pii, Type: "EMAIL"},
		{Literal: "bob@example.org", Kind: pii, Type: "EMAIL"},
		{Literal: "555-010-7788", Kind: pii, Type: "PHONE_US"},
		{Literal: "123-45-6789", Kind: pii, Type: "SSN"},
		{Literal: "AKIAIOSFODNN7EXAMPLE", Kind: secret, Type: "AWS_ACCESS_KEY_ID"},
	}}
}

// engineServer serves a guardrail.Engine as GuardrailEngineService.
type engineServer struct {
	pb.UnimplementedGuardrailEngineServiceServer
	eng guardrail.Engine
}

func (s engineServer) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return s.eng.Scan(ctx, req)
}

// serveEngine serves eng over real gRPC on loopback for the test, so the
// CLI's --engine path is the one under test, and returns its address.
func serveEngine(t *testing.T, eng guardrail.Engine) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterGuardrailEngineServiceServer(srv, engineServer{eng: eng})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

// resetGuardrailFlags clears the package-level flag vars between runs;
// cobra keeps them across Execute calls in one process.
func resetGuardrailFlags() {
	guardrailEngineAddr, guardrailKinds, guardrailJSON = "", nil, false
	guardrailOut, guardrailPolicyFile, guardrailVaultFile = "", "", ""
	guardrailRedactKey, guardrailSignKey, guardrailAttestFile = "", "", ""
	guardrailPublicKey, guardrailKeygenPrefix = "", ""
	guardrailRequireKinds = nil
	guardrailTrustBundle, guardrailSignerAdd, guardrailSignerLabel = "", "", ""
	guardrailSignerReason, guardrailSignerOut = "", ""
}

// guardrailTestHomeEnv marks the private HOME runGuardrail set for the
// current test, so later runs in the same test keep it (and anything the
// test wrote there) instead of minting a new one.
const guardrailTestHomeEnv = "CONTAINARIUM_GUARDRAIL_TEST_HOME"

// runGuardrail runs `containarium guardrail <args>`. A scan or apply that
// names no --engine gets cmdTestEngine, served for the test: there is no
// built-in engine to fall back to (runGuardrailNoEngine tests that path).
func runGuardrail(t *testing.T, args ...string) (string, error) {
	t.Helper()
	if len(args) > 0 && (args[0] == "scan" || args[0] == "apply") && !slices.Contains(args, "--engine") {
		args = append(args, "--engine", serveEngine(t, cmdTestEngine()))
	}
	return runGuardrailNoEngine(t, args...)
}

// runGuardrailNoEngine runs the command exactly as given.
func runGuardrailNoEngine(t *testing.T, args ...string) (string, error) {
	t.Helper()
	resetGuardrailFlags()
	// Hermetic: no developer or CI credentials file, certs or server env
	// may change which mode apply/verify run in (#2368). A test that wants
	// a login's credentials writes them into this HOME itself.
	if home := os.Getenv("HOME"); home == "" || os.Getenv(guardrailTestHomeEnv) != home {
		home = t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv(guardrailTestHomeEnv, home)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(os.Getenv("HOME"), ".config"))
	serverAddr, explicitServerAddr, authToken = "", "", ""
	certsDir, insecure, httpMode = "", false, false
	var out, errb bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errb)
	rootCmd.SetArgs(append([]string{"guardrail"}, args...))
	defer rootCmd.SetArgs(nil)
	err := rootCmd.Execute()
	return out.String() + errb.String(), err
}

// No --engine is "guardrails not configured" (#3952): scan and apply fail
// before reading or writing anything, and never fall back to a built-in
// detector. verify needs no engine and is unaffected (tested below).
// The mock engine's answer is not a scan (#3952): apply writes nothing and
// no attestation, and an attestation that names the mock does not verify,
// so mock output can never stand behind a PASS.
func TestGuardrail_MockEngineIsRefused(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "a.txt"), []byte("note "+guardrail.MockMarker(pb.GuardrailKind_GUARDRAIL_KIND_PII)+"\n"), 0o644))
	out := filepath.Join(work, "clean")
	o, err := runGuardrail(t, "apply", in, "--out", out, "--engine", serveEngine(t, guardrail.MockEngine{}))
	if !errors.Is(err, guardrail.ErrMockEngine) {
		t.Fatalf("apply with the mock engine: want ErrMockEngine, got %v\n%s", err, o)
	}
	if _, err := os.Stat(out + ".attestation.json"); err == nil {
		t.Fatal("an attestation was written from the mock engine's answer")
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("output was written from the mock engine's answer")
	}
	if _, err := os.Stat(out + ".redaction.key"); err == nil {
		t.Fatal("a redaction key minted by the refused run was left behind")
	}

	att := filepath.Join(work, "mock.attestation.json")
	must(t, os.WriteFile(att, []byte(`{"engineId":"`+guardrail.MockEngineID+`","verdict":"GUARDRAIL_VERDICT_PASS"}`), 0o644))
	if _, err := runGuardrailNoEngine(t, "verify", out, "--attestation", att); !errors.Is(err, guardrail.ErrMockEngine) {
		t.Fatalf("verify of a mock attestation: want ErrMockEngine, got %v", err)
	}
}

// A run whose engine fails writes nothing, the redaction key it would have
// minted included.
func TestGuardrail_ApplyEngineFailureLeavesNoKey(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "a.txt"), []byte("key AKIAIOSFODNN7EXAMPLE\n"), 0o644))
	out := filepath.Join(work, "clean")
	eng := &guardrailtest.Engine{Err: status.Error(codes.Unavailable, "engine down")}
	if _, err := runGuardrail(t, "apply", in, "--out", out, "--engine", serveEngine(t, eng)); err == nil {
		t.Fatal("apply with a failing engine succeeded")
	}
	for _, p := range []string{out, out + ".attestation.json", out + ".vault.json", out + ".redaction.key"} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was written by a run whose engine failed", p)
		}
	}
}

func TestGuardrail_NoEngineIsNotConfigured(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "a.txt"), []byte("key AKIAIOSFODNN7EXAMPLE\n"), 0o644))
	out := filepath.Join(work, "clean")
	for _, args := range [][]string{{"scan", in}, {"apply", in, "--out", out}} {
		o, err := runGuardrailNoEngine(t, args...)
		if !errors.Is(err, guardrail.ErrNotConfigured) {
			t.Errorf("%s: want ErrNotConfigured, got %v\n%s", args[0], err, o)
		}
		if strings.Contains(o, "AWS_ACCESS_KEY_ID") || strings.Contains(o, "SECRET") {
			t.Errorf("%s: something detected with no engine configured:\n%s", args[0], o)
		}
	}
	for _, p := range []string{out, out + ".attestation.json", out + ".vault.json"} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was written with no engine configured", p)
		}
	}
}

// The whole flow on the scripted engine: keygen -> apply -> verify, then
// the two ways verify must refuse (tampered bytes, wrong key).
func TestGuardrail_ApplyThenVerify(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	if err := os.MkdirAll(filepath.Join(in, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(filepath.Join(in, "note.txt"), []byte("Contact ann@example.com or 555-010-7788. SSN 123-45-6789.\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(in, "sub", "clean.txt"), []byte("release notes 4.12.1, nothing personal\n"), 0o644))
	out := filepath.Join(work, "clean")
	keys := filepath.Join(work, "tenant")

	if o, err := runGuardrail(t, "keygen", "--out", keys); err != nil {
		t.Fatalf("keygen: %v\n%s", err, o)
	}
	o, err := runGuardrail(t, "apply", in, "--out", out, "--sign-key", keys+".key")
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, o)
	}
	if !strings.Contains(o, "verdict: PASS") {
		t.Errorf("apply output:\n%s", o)
	}
	wiped, _ := os.ReadFile(filepath.Join(out, "note.txt"))
	for _, leaked := range []string{"ann@example.com", "555-010-7788", "123-45-6789"} {
		if strings.Contains(string(wiped), leaked) {
			t.Errorf("%q survived in the wiped output: %s", leaked, wiped)
		}
	}
	if clean, _ := os.ReadFile(filepath.Join(out, "sub", "clean.txt")); !strings.Contains(string(clean), "nothing personal") {
		t.Errorf("clean file not mirrored: %q", clean)
	}
	for _, side := range []string{out + ".vault.json", out + ".redaction.key", out + ".attestation.json"} {
		if _, err := os.Stat(side); err != nil {
			t.Errorf("expected %s beside --out: %v", side, err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "..", "clean", "clean.vault.json")); err == nil {
		t.Error("vault must never land inside --out (it would be hashed into the subject)")
	}

	if o, err := runGuardrail(t, "verify", out, "--attestation", out+".attestation.json", "--public-key", keys+".pub"); err != nil {
		t.Fatalf("verify: %v\n%s", err, o)
	}

	// A consumer that received altered bytes must be refused.
	must(t, os.WriteFile(filepath.Join(out, "note.txt"), []byte("edited after attestation\n"), 0o600))
	if _, err := runGuardrail(t, "verify", out, "--attestation", out+".attestation.json", "--public-key", keys+".pub"); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("verify after tamper: want digest error, got %v", err)
	}
	// And one holding somebody else's public key must be refused by name.
	other := filepath.Join(work, "other")
	if _, err := runGuardrail(t, "keygen", "--out", other); err != nil {
		t.Fatal(err)
	}
	if _, err := runGuardrail(t, "verify", out, "--attestation", out+".attestation.json", "--public-key", other+".pub"); err == nil || !strings.Contains(err.Error(), "signed by key") {
		t.Errorf("verify with wrong key: got %v", err)
	}
}

// `guardrail apply` is the single-box case: the data owner runs it against
// their own engine, so it names no tenant (#3764).
func TestGuardrail_ApplyNamesNoTenant(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "a.txt"), []byte("Contact ann@example.com\n"), 0o644))
	eng := cmdTestEngine()
	if o, err := runGuardrail(t, "apply", in, "--out", filepath.Join(work, "clean"), "--engine", serveEngine(t, eng)); err != nil {
		t.Fatalf("apply: %v\n%s", err, o)
	}
	if eng.Calls() != 2 {
		t.Fatalf("engine calls = %d, want the scan and the re-scan", eng.Calls())
	}
	if got := eng.LastRequest().GetTenantId(); got != "" {
		t.Fatalf("apply scan tenant_id = %q, want empty", got)
	}
}

// A file the loader cannot decode is a gap, and a gap fails the gate —
// the attestation is still written, saying FAIL.
func TestGuardrail_ApplyFailsOnGap(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	must(t, os.WriteFile(filepath.Join(in, "ok.txt"), []byte("fine\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(in, "blob.bin"), []byte{0xff, 0xfe, 0x00}, 0o644))
	out := filepath.Join(work, "clean")
	o, err := runGuardrail(t, "apply", in, "--out", out)
	if err == nil || !strings.Contains(err.Error(), "gap") {
		t.Fatalf("want gate failure naming the gap, got err=%v\n%s", err, o)
	}
	att, rerr := os.ReadFile(out + ".attestation.json")
	if rerr != nil || !strings.Contains(string(att), "GUARDRAIL_VERDICT_FAIL") {
		t.Errorf("attestation must record the FAIL: %v %s", rerr, att)
	}
}

// A file named like a reference or manifest unit is scanned and redacted like
// any other, and keeps its name in --out (#4440).
func TestGuardrail_ApplyRedactsReservedPrefixNames(t *testing.T) {
	work := t.TempDir()
	in := filepath.Join(work, "raw")
	must(t, os.MkdirAll(in, 0o755))
	names := []string{"ref:x", "manifest:x"}
	for _, n := range names {
		must(t, os.WriteFile(filepath.Join(in, n), []byte("Contact ann@example.com\n"), 0o644))
	}
	out := filepath.Join(work, "clean")
	if o, err := runGuardrail(t, "apply", in, "--out", out); err != nil {
		t.Fatalf("apply: %v\n%s", err, o)
	}
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(out, n))
		if err != nil {
			t.Errorf("%s is not in --out under its own name: %v", n, err)
			continue
		}
		if strings.Contains(string(b), "ann@example.com") || !strings.Contains(string(b), "[[EMAIL:") {
			t.Errorf("%s was not redacted: %q", n, b)
		}
	}
}

func TestGuardrail_ScanJSONNeverPrintsText(t *testing.T) {
	in := t.TempDir()
	must(t, os.WriteFile(filepath.Join(in, "a.txt"), []byte("mail bob@example.org\n"), 0o644))
	o, err := runGuardrail(t, "scan", in, "--json", "--kind", "pii")
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, o)
	}
	if !strings.Contains(o, `"EMAIL"`) || strings.Contains(o, "bob@example.org") {
		t.Errorf("scan --json must name the type and never the text:\n%s", o)
	}
	if _, err := runGuardrail(t, "scan", in, "--kind", "bogus"); err == nil {
		t.Error("unknown --kind must be rejected")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
