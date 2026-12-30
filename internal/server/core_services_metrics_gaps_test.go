package server

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"
	"time"
)

// The health probes run while the daemon starts, so a service that accepts the
// connection and never answers must not hold the start: curl gives up by
// itself, and the exec that runs it has its own deadline (#4765).
func TestMetricsHealthProbesAreBounded(t *testing.T) {
	b := newSetupBox(t)
	b.vmUp, b.grafanaUp = true, true
	cs := newSetupServices(t, b)
	var bounded []string
	b.ExecWithTimeoutFunc = func(name string, cmd []string, timeout time.Duration) error {
		if timeout <= 0 || timeout > time.Minute {
			t.Errorf("exec timeout of %v is %s, want at most a minute", cmd, timeout)
		}
		if !slices.Contains(cmd, "--max-time") {
			t.Errorf("curl has no --max-time: %v", cmd)
		}
		bounded = append(bounded, strings.Join(cmd, " "))
		return b.Exec(name, cmd)
	}

	for _, probe := range []func() error{
		func() error { return cs.metricsHealth(t.Context()) },
		func() error { return cs.waitForVictoriaMetrics(t.Context()) },
		func() error { return cs.waitForGrafana(t.Context()) },
	} {
		if err := probe(); err != nil {
			t.Fatal(err)
		}
	}
	if len(bounded) != 4 || len(b.execs) != 4 {
		t.Errorf("want all 4 probes run with a deadline; bounded=%q all=%q", bounded, b.execs)
	}
}

// A running metrics container may not have its address yet. Returning the empty
// one gave the daemon "http://:8428" (#4765).
func TestEnsureVictoriaMetrics_RunningContainerWithNoAddressYet(t *testing.T) {
	for _, gotAddress := range []bool{true, false} {
		t.Run(fmt.Sprintf("address arrives=%t", gotAddress), func(t *testing.T) {
			b := newSetupBox(t)
			b.addRunning(CoreVictoriaMetricsContainer, coreSetupComplete)
			b.Containers[CoreVictoriaMetricsContainer].IPAddress = ""
			if !gotAddress {
				b.WaitForNetworkFunc = func(string, time.Duration) (string, error) {
					return "", errors.New("timeout waiting for container network")
				}
			}
			cs := newSetupServices(t, b)

			ip, err := cs.EnsureVictoriaMetrics(t.Context(), "10.100.0.242")
			if gotAddress && (err != nil || ip != b.WaitNetworkIP) {
				t.Errorf("ip=%q err=%v, want the address once it arrives", ip, err)
			}
			if !gotAddress && err == nil {
				t.Errorf("no address, but ip=%q and no error", ip)
			}
		})
	}
}

// With app hosting on, a pending metrics container gives no detected address.
// If setup then never reaches it, the log has to say monitoring is off (#4765).
func TestWarnMonitoringOff(t *testing.T) {
	tests := []struct {
		name       string
		appHosting bool
		url        string
		wantWarn   bool
	}{
		{"app hosting, no address", true, "", true},
		{"app hosting, address", true, "http://10.0.0.3:8428", false},
		{"no app hosting", false, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var lines []string
			warnMonitoringOff(tt.appHosting, tt.url, func(format string, args ...any) {
				lines = append(lines, fmt.Sprintf(format, args...))
			})
			if warned := len(lines) == 1 && strings.Contains(lines[0], "Monitoring is off"); warned != tt.wantWarn {
				t.Errorf("warned=%t, want %t; lines=%q", warned, tt.wantWarn, lines)
			}
		})
	}
}

// The warning covers a failed PostgreSQL setup and a missing Incus client only
// if it sits where those paths end up: at the skipAppHosting label.
func TestNewDualServerWarnsMonitoringOffOnEveryPath(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "dual_server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		label, ok := n.(*ast.LabeledStmt)
		if !ok || label.Label.Name != "skipAppHosting" {
			return true
		}
		if stmt, ok := label.Stmt.(*ast.ExprStmt); ok {
			if call, ok := stmt.X.(*ast.CallExpr); ok {
				id, ok := call.Fun.(*ast.Ident)
				found = ok && id.Name == "warnMonitoringOff"
			}
		}
		return false
	})
	if !found {
		t.Error("the statement at skipAppHosting is not the warnMonitoringOff call")
	}
}

// Several paths end in this warning, so it must not name a cause of its own
// (#4787). Each path logs its cause where it happens.
func TestWarnMonitoringOffNamesNoCause(t *testing.T) {
	var lines []string
	warnMonitoringOff(true, "", func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	})
	if len(lines) != 1 {
		t.Fatalf("lines=%q, want one", lines)
	}
	for _, cause := range []string{"Incus", "PostgreSQL", "earlier error"} {
		if strings.Contains(lines[0], cause) {
			t.Errorf("warning names %q, which is wrong on some paths: %q", cause, lines[0])
		}
	}
}

// With no local PostgreSQL address, VictoriaMetrics is not set up and nothing
// has failed before it, so that branch has to say why (#4787).
func TestNewDualServerLogsNoPostgresAddressForMetrics(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "dual_server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		stmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		cond, ok := stmt.Cond.(*ast.BinaryExpr)
		if !ok || cond.Op != token.NEQ {
			return true
		}
		if id, ok := cond.X.(*ast.Ident); !ok || id.Name != "postgresIP" || stmt.Else == nil {
			return true
		}
		ast.Inspect(stmt.Else, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && strings.Contains(lit.Value, "no local PostgreSQL address") {
				found = true
			}
			return true
		})
		return true
	})
	if !found {
		t.Error(`the "if postgresIP != """ branch has no else that logs why VictoriaMetrics is skipped`)
	}
}
