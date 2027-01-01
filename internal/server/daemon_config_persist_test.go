//go:build !containarium_client

package server

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"log"
	"maps"
	"slices"
	"strings"
	"testing"
)

type fakeDaemonConfigSink struct{ saved map[string]string }

func (f *fakeDaemonConfigSink) SetAll(_ context.Context, config map[string]string) error {
	f.saved = maps.Clone(config)
	return nil
}

// A start that could not read the saved config runs on flag defaults, and
// must not save them over the rows it failed to read (#4617).
func TestPersistDaemonConfig(t *testing.T) {
	running := DualServerConfig{
		BaseDomain: "apps.example.com", HTTPPort: 9000, GRPCPort: 6000, GRPCAddress: "10.1.2.3",
		EnableREST: true, EnableMTLS: true, EnableAppHosting: true,
	}
	unread := running
	unread.DaemonConfigUnread = true
	saved := map[string]string{
		"base_domain": "apps.example.com", "http_port": "9000", "grpc_port": "6000", "listen_address": "10.1.2.3",
		"enable_rest": "true", "enable_mtls": "true", "enable_app_hosting": "true",
	}
	tests := []struct {
		name    string
		config  DualServerConfig
		noStore bool
		want    map[string]string
		wantLog string
	}{
		{"read succeeded: saved", running, false, saved, "Daemon config persisted to PostgreSQL"},
		{"read failed: not saved", unread, false, nil, "not saving this start's daemon config"},
		{"never connected: says so too", unread, true, nil, "not saving this start's daemon config"},
		{"no store configured: silent", running, true, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			old := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(old)

			fake := &fakeDaemonConfigSink{}
			var sink daemonConfigSink = fake
			if tt.noStore {
				sink = nil
			}
			persistDaemonConfig(context.Background(), sink, &tt.config)
			if !maps.Equal(fake.saved, tt.want) {
				t.Errorf("saved %v, want %v", fake.saved, tt.want)
			}
			if tt.wantLog == "" && logs.Len() != 0 || !strings.Contains(logs.String(), tt.wantLog) {
				t.Errorf("log = %q, want it to contain %q", logs.String(), tt.wantLog)
			}
		})
	}
}

// Start cannot run in a unit test, so check in its syntax tree that it saves
// the running config: a top-level statement, so no branch can skip it, with the
// daemon's own store and config (#4659).
func TestStartPersistsDaemonConfig(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "dual_server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var body *ast.BlockStmt
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil && fn.Name.Name == "Start" &&
			types.ExprString(fn.Recv.List[0].Type) == "*DualServer" {
			body = fn.Body
		}
	}
	if body == nil {
		t.Fatal("dual_server.go no longer declares (*DualServer).Start")
	}

	var calls []string
	var callPos token.Pos
	for _, stmt := range body.List {
		if expr, ok := stmt.(*ast.ExprStmt); ok {
			if call, ok := expr.X.(*ast.CallExpr); ok && types.ExprString(call.Fun) == "persistDaemonConfig" {
				calls = append(calls, types.ExprString(call))
				callPos = call.Pos()
			}
		}
	}
	if want := []string{"persistDaemonConfig(ctx, configSink, ds.config)"}; !slices.Equal(calls, want) {
		t.Errorf("Start's top-level persistDaemonConfig calls = %q, want %q", calls, want)
	}

	var sinks []string // every value given to configSink before the call
	ast.Inspect(body, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && assign.Pos() < callPos && len(assign.Lhs) == len(assign.Rhs) {
			for i, lhs := range assign.Lhs {
				if types.ExprString(lhs) == "configSink" {
					sinks = append(sinks, types.ExprString(assign.Rhs[i]))
				}
			}
		}
		return true
	})
	if want := []string{"ds.daemonConfigStore"}; !slices.Equal(sinks, want) {
		t.Errorf("configSink is assigned %q before the call, want %q", sinks, want)
	}
}
