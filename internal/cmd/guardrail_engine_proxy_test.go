package cmd

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// #3996: an engine is on this machine, so no command may reach it through a
// proxy. localEngineTarget accepts any port string, and gRPC hands a target
// whose port is not a number to HTTPS_PROXY, loopback host or not, so the
// dial itself must not use a proxy.

// proxyProbeEnv names the command a re-executed test binary runs. A separate
// process because the proxy variables are read once per process.
const proxyProbeEnv = "CONTAINARIUM_TEST_ENGINE_PROXY_PROBE"

func TestGuardrail_EngineIsNeverDialledThroughAProxy(t *testing.T) {
	const target = "localhost:not-a-port"
	if command := os.Getenv(proxyProbeEnv); command != "" {
		switch command {
		case "scan", "apply":
			work, in := engineInputDir(t)
			args := []string{command, in, "--engine", target}
			if command == "apply" {
				args = append(args, "--out", filepath.Join(work, "clean"))
			}
			if o, err := runGuardrailNoEngine(t, args...); err == nil {
				t.Fatalf("%s reached an engine:\n%s", command, o)
			}
		case "redact":
			if _, _, code := runRedact(t, "mail ann@example.com\n", "--engine", target, "--timeout", "2s"); code == 0 {
				t.Fatal("redact reached an engine")
			}
		case "hook":
			in := `{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
			runHook(t, in, "PreToolUse", "--engine", target, "--engine-wait", "200ms")
		default:
			t.Fatalf("unknown command %q", command)
		}
		t.Log("probe ran " + command)
		return
	}

	for _, command := range []string{"scan", "apply", "redact", "hook"} {
		t.Run(command, func(t *testing.T) {
			proxy, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = proxy.Close() }()
			var connections atomic.Int32
			go func() {
				for {
					c, err := proxy.Accept()
					if err != nil {
						return
					}
					connections.Add(1)
					_ = c.Close()
				}
			}()

			url := "http://" + proxy.Addr().String()
			child := exec.Command(os.Args[0], "-test.run=^TestGuardrail_EngineIsNeverDialledThroughAProxy$", "-test.v", "-test.timeout=60s")
			child.Env = append(os.Environ(), proxyProbeEnv+"="+command,
				"HTTPS_PROXY="+url, "https_proxy="+url, "NO_PROXY=", "no_proxy=")
			out, err := child.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "probe ran "+command) {
				t.Fatalf("the probe did not run: %v\n%s", err, out)
			}
			if n := connections.Load(); n != 0 {
				t.Errorf("%s made %d connection(s) to the proxy", command, n)
			}
		})
	}
}
