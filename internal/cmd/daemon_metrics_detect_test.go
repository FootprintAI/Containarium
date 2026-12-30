//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The startup auto-detect decides whether the server ever runs
// EnsureVictoriaMetrics: an address skips it. So an unfinished metrics
// container must not give one, or its setup is never resumed (#4746).
func TestDetectCoreVictoriaMetricsURL(t *testing.T) {
	const key = "user.containarium.setup"
	const url = "http://10.0.0.3:8428"
	pending := fakePostgresHost{ip: "10.0.0.3", config: map[string]string{key: "pending"}}
	unreadable := fakePostgresHost{ip: "10.0.0.3", configErr: errors.New("boom")}
	tests := []struct {
		name       string
		host       fakePostgresHost
		appHosting bool
		want       string
	}{
		{"setup complete", fakePostgresHost{ip: "10.0.0.3", config: map[string]string{key: "complete"}}, true, url},
		{"created before the marker existed", fakePostgresHost{ip: "10.0.0.3", config: map[string]string{}}, true, url},
		{"setup unfinished", pending, true, ""},
		{"marker unreadable", unreadable, true, ""},
		// Without app hosting the server never runs setup, so dropping the
		// address would only turn monitoring off.
		{"setup unfinished, no app hosting", pending, false, url},
		{"marker unreadable, no app hosting", unreadable, false, url},
		{"no container", fakePostgresHost{findErr: errors.New("none")}, true, ""},
		// "http://:8428" is not an address (#4765).
		{"no IP yet", fakePostgresHost{config: map[string]string{key: "complete"}}, true, ""},
		{"no IP yet, no app hosting", fakePostgresHost{config: map[string]string{}}, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := detectCoreVictoriaMetricsURL(tt.host, tt.appHosting, t.Logf); got != tt.want {
				t.Errorf("URL = %q, want %q", got, tt.want)
			}
		})
	}
}

// The saved daemon config can turn app hosting on, and detection drops an
// unfinished metrics container only with app hosting. So runDaemon must load
// that config before it detects; the other order leaves the marker pending on a
// host where app hosting comes from the config and not from --app-hosting
// (#4765).
func TestRunDaemonDetectsVictoriaMetricsAfterSavedConfig(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "daemon.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string][]token.Pos{}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "runDaemon" {
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok {
						calls[id.Name] = append(calls[id.Name], call.Pos())
					}
				}
				return true
			})
		}
	}
	load, detect := calls["loadSavedDaemonConfig"], calls["detectCoreVictoriaMetricsURL"]
	if len(load) != 1 || len(detect) != 1 {
		t.Fatalf("runDaemon calls loadSavedDaemonConfig %d times and detectCoreVictoriaMetricsURL %d times, want once each", len(load), len(detect))
	}
	if detect[0] < load[0] {
		t.Error("runDaemon detects VictoriaMetrics before it loads the saved config")
	}
}
