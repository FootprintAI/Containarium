package cmd

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3996: the text a scan sends to the engine is the data being protected,
// and the connection is plaintext, so --engine takes the hook's rule
// (localEngineTarget): a unix socket or a loopback address.

// serveEngineOn serves eng on an already chosen listener address.
func serveEngineOn(t *testing.T, eng *guardrailtest.Engine, network, address string) string {
	t.Helper()
	lis, err := net.Listen(network, address)
	if err != nil {
		t.Skipf("listen %s %s: %v", network, address, err)
	}
	srv := grpc.NewServer()
	pb.RegisterGuardrailEngineServiceServer(srv, engineServer{eng: eng})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

func engineInputDir(t *testing.T) (work, in string) {
	t.Helper()
	work = t.TempDir()
	in = filepath.Join(work, "in")
	if err := os.MkdirAll(in, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(in, "a.txt"), []byte("mail ann@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return work, in
}

func TestGuardrail_NonLocalEngineIsRefused(t *testing.T) {
	// A listener these targets can really reach, so a CLI that dials them
	// shows up as an engine call and not only as a connection error.
	// 0.0.0.0 is not a loopback address, though connecting to it reaches
	// this machine; the scheme forms are not host:port.
	eng := cmdTestEngine()
	_, port, err := net.SplitHostPort(serveEngine(t, eng))
	if err != nil {
		t.Fatal(err)
	}
	targets := []string{
		"0.0.0.0:" + port,
		"dns:///127.0.0.1:" + port,
		"passthrough:///127.0.0.1:" + port,
		"192.0.2.10:9090",
		"[2001:db8::1]:9090",
		"engine.example.com:9090",
		":" + port,
	}
	commands := map[string]func(in, out string) []string{
		"scan":  func(in, _ string) []string { return []string{"scan", in} },
		"apply": func(in, out string) []string { return []string{"apply", in, "--out", out} },
	}
	for name, argv := range commands {
		for _, target := range targets {
			t.Run(name+" "+target, func(t *testing.T) {
				work, in := engineInputDir(t)
				out := filepath.Join(work, "clean")
				before := eng.Calls()
				o, err := runGuardrailNoEngine(t, append(argv(in, out), "--engine", target)...)
				if err == nil {
					t.Fatalf("--engine %s was accepted:\n%s", target, o)
				}
				if !strings.Contains(err.Error(), "--engine") || !strings.Contains(err.Error(), "loopback") {
					t.Errorf("the error must name the rule, got: %v", err)
				}
				if eng.Calls() != before {
					t.Error("the text was sent to the engine")
				}
				for _, p := range []string{out, out + ".redaction.key", out + ".vault.json", out + ".attestation.json"} {
					if _, err := os.Stat(p); err == nil {
						t.Errorf("%s was written by a refused run", p)
					}
				}
			})
		}
	}
}

// verify checks a signature and a digest and sends nothing to any engine, so
// it takes no --engine. A change that gives it one must apply the same rule
// and replace this test.
func TestGuardrail_VerifyTakesNoEngine(t *testing.T) {
	work, in := engineInputDir(t)
	_, err := runGuardrailNoEngine(t, "verify", in, "--attestation", filepath.Join(work, "att.json"), "--engine", "192.0.2.10:9090")
	if err == nil || !strings.Contains(err.Error(), "unknown flag: --engine") {
		t.Fatalf("verify --engine: want an unknown-flag error, got %v", err)
	}
}

func TestGuardrail_LocalEngineIsAccepted(t *testing.T) {
	// Not t.TempDir: a unix socket path has a short length limit.
	sockDir, err := os.MkdirTemp("", "ge")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	tcp := func(listen, host string) func(*testing.T, *guardrailtest.Engine) string {
		return func(t *testing.T, eng *guardrailtest.Engine) string {
			_, port, err := net.SplitHostPort(serveEngineOn(t, eng, "tcp", listen))
			if err != nil {
				t.Fatal(err)
			}
			return net.JoinHostPort(host, port)
		}
	}
	unix := func(name, prefix string) func(*testing.T, *guardrailtest.Engine) string {
		return func(t *testing.T, eng *guardrailtest.Engine) string {
			return prefix + serveEngineOn(t, eng, "unix", filepath.Join(sockDir, name))
		}
	}
	targets := map[string]func(*testing.T, *guardrailtest.Engine) string{
		"IPv4 loopback": tcp("127.0.0.1:0", "127.0.0.1"),
		"IPv6 loopback": tcp("[::1]:0", "::1"),
		"localhost":     tcp("127.0.0.1:0", "localhost"),
		"socket path":   unix("a.sock", ""),
		"unix:// URL":   unix("b.sock", "unix://"),
	}
	for name, serve := range targets {
		for _, command := range []string{"scan", "apply"} {
			t.Run(command+" "+name, func(t *testing.T) {
				_ = os.Remove(filepath.Join(sockDir, "a.sock"))
				_ = os.Remove(filepath.Join(sockDir, "b.sock"))
				eng := cmdTestEngine()
				work, in := engineInputDir(t)
				args := []string{command, in, "--engine", serve(t, eng)}
				if command == "apply" {
					args = append(args, "--out", filepath.Join(work, "clean"))
				}
				if o, err := runGuardrailNoEngine(t, args...); err != nil {
					t.Fatalf("%v\n%s", err, o)
				}
				if eng.Calls() == 0 {
					t.Error("the engine was never called")
				}
			})
		}
	}
}
