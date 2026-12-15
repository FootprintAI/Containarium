package guardrail

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Containarium detects nothing itself (#3952): detection is an external
// engine's job, behind GuardrailEngineService. This guard fails when a
// built-in detector comes back into the tree, by any of these signs in a
// non-test Go file:
//
//   - it imports guardrailtest, the scripted engine, which is for tests;
//   - it builds a GuardrailFinding: only an engine produces findings;
//   - it declares a Scan method answering a GuardrailScanResponse: that is
//     an engine;
//   - in a guardrail package or the gateway, it compiles a regular
//     expression that is not one of the structural ones listed below
//     (markers, ids, versions). A detection pattern is exactly that.
//
// It is a tripwire, not a proof. It reads syntax, so a detector written to
// avoid these signs (string matching by hand, a pattern table under another
// name, a package outside the guarded paths) passes it. It catches the
// built-in engine coming back the way it was written before, and makes any
// new exception a visible, reviewed allow-list change. Review is what keeps
// detectors out; this keeps review from missing an obvious one.
//
// Two more checks sit beside it: the mock engine is reached from exactly one
// place, the flag-gated `guardrail engine serve --mock`
// (TestMockEngineOnlyBehindTheServeFlag), and no shipped binary links the
// scripted test engine (TestNoShippedBinaryDependsOnGuardrailtest).
//
// Out of scope: internal/audit/redact.go masks credentials in audit log
// lines and is not part of the guardrail detection path.
//
// Adding to an allow-list below is a reviewed change: say in the PR why the
// entry is not a detector.

// findingBuilders may construct a GuardrailFinding: the test-support
// scripted engine, the flag-gated mock (`guardrail engine serve --mock`),
// which flags only its documented marker strings, and the e2e fixture engine,
// which flags only the literal markers in its fixture file. The fixture is
// test-only: no cmd/ package imports it, and it never ships.
var findingBuilders = map[string]bool{
	"internal/guardrail/guardrailtest/engine.go": true,
	"internal/guardrail/engine_mock.go":          true,
	"test/e2e/guardrail/fixtureengine/main.go":   true,
}

// scanImplementers may declare Scan(...) (*GuardrailScanResponse, error):
// the gRPC client, the scripted and mock engines, the RPC adapter that
// serves the mock, and the e2e fixture engine (test-only, see findingBuilders).
var scanImplementers = map[string]bool{
	"internal/guardrail/engine.go":               true,
	"internal/guardrail/engine_mock.go":          true,
	"internal/guardrail/guardrailtest/engine.go": true,
	"internal/cmd/guardrail_engine.go":           true,
	"test/e2e/guardrail/fixtureengine/main.go":   true,
}

// structuralRegexps are the regular expressions allowed in the guarded
// packages, by file and variable name. None of them looks for sensitive
// content.
var structuralRegexps = map[string]bool{
	"internal/guardrail/redact.go placeholderRE":        true, // a placeholder this flow wrote
	"internal/guardrail/redact_text.go numberedRE":      true, // a numbered placeholder this flow wrote, to pick the next number
	"internal/guardrailhook/scan.go markerRE":           true, // the same placeholder, in the hook
	"internal/guardraildropin/coverage.go versionRE":    true, // a client version string
	"internal/guardrailpolicy/validate.go keyIDPattern": true, // a signer key id
	"internal/modelgateway/keyowner.go keyOwnerIDRE":    true, // a key owner id
	"internal/modelgateway/providers.go providerNameRE": true, // a provider name
}

// regexpGuarded reports whether a file is in a package whose regular
// expressions are checked.
func regexpGuarded(rel string) bool {
	return strings.HasPrefix(rel, "internal/guardrail") ||
		strings.HasPrefix(rel, "internal/modelgateway/") ||
		strings.HasPrefix(rel, "internal/cmd/guardrail")
}

func TestNoBuiltInDetectionRules(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	var problems []string
	fset := token.NewFileSet()
	// test/e2e/guardrail holds the fixture engine for the data guardrail
	// e2e lane; it is walked so its findings and Scan are reviewed too.
	for _, top := range []string{"internal", "cmd", "test/e2e/guardrail"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			problems = append(problems, inspectForDetectors(rel, f)...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func inspectForDetectors(rel string, f *ast.File) []string {
	var out []string
	for _, imp := range f.Imports {
		if strings.HasSuffix(strings.Trim(imp.Path.Value, `"`), "/internal/guardrail/guardrailtest") {
			out = append(out, rel+": imports the scripted test engine outside a test (#3952)")
		}
	}
	// The variable a regexp.Compile call is assigned to, by position.
	owner := map[token.Pos]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok && len(vs.Names) > 0 {
			for _, v := range vs.Values {
				ast.Inspect(v, func(m ast.Node) bool {
					if c, ok := m.(*ast.CallExpr); ok {
						owner[c.Pos()] = vs.Names[0].Name
					}
					return true
				})
			}
		}
		return true
	})
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			if typeName(n.Type) == "GuardrailFinding" && !findingBuilders[rel] {
				out = append(out, rel+": builds a GuardrailFinding; Containarium carries no detector (#3952)")
			}
		case *ast.FuncDecl:
			if n.Name.Name == "Scan" && n.Recv != nil && returnsScanResponse(n.Type) && !scanImplementers[rel] {
				out = append(out, rel+": declares an engine Scan method; detection belongs to an external engine (#3952)")
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok || !regexpGuarded(rel) {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "regexp" && strings.Contains(sel.Sel.Name, "Compile") {
				if key := rel + " " + owner[n.Pos()]; !structuralRegexps[key] {
					out = append(out, rel+": compiles a regular expression ("+owner[n.Pos()]+") in a guardrail package; detection patterns do not belong in this repository (#3952)")
				}
			}
		}
		return true
	})
	return out
}

func typeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return t.Sel.Name
	}
	return ""
}

func returnsScanResponse(ft *ast.FuncType) bool {
	if ft.Results == nil {
		return false
	}
	for _, r := range ft.Results.List {
		if star, ok := r.Type.(*ast.StarExpr); ok && typeName(star.X) == "GuardrailScanResponse" {
			return true
		}
	}
	return false
}

// mockEngineUsers may name the MockEngine type outside its own file: only
// the serve command, behind --mock. The daemon, the gateway and the hook
// never construct it, so it can never answer for real data.
var mockEngineUsers = map[string]bool{
	"internal/cmd/guardrail_engine.go": true,
}

func TestMockEngineOnlyBehindTheServeFlag(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, top := range []string{"internal", "cmd", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if rel == "internal/guardrail/engine_mock.go" || mockEngineUsers[rel] {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if n.Sel.Name == "MockEngine" {
						t.Errorf("%s: names MockEngine; only `guardrail engine serve --mock` may (#3952)", rel)
					}
				case *ast.Ident:
					if n.Name == "MockEngine" && f.Name.Name == "guardrail" {
						t.Errorf("%s: names MockEngine; only `guardrail engine serve --mock` may (#3952)", rel)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// No binary built from cmd/ links guardrailtest, under either build of the
// CLI. The import check above sees only direct imports; this sees the
// whole dependency graph.
func TestNoShippedBinaryDependsOnGuardrailtest(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain on PATH")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, tags := range []string{"", "containarium_client"} {
		cmd := exec.Command(gobin, "list", "-deps", "-tags", tags, "./cmd/...") // #nosec G204 -- fixed arguments
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list -deps -tags %q ./cmd/...: %v", tags, err)
		}
		for _, pkg := range strings.Fields(string(out)) {
			if strings.HasSuffix(pkg, "/internal/guardrail/guardrailtest") {
				t.Errorf("a binary under cmd/ (tags %q) depends on %s (#3952)", tags, pkg)
			}
		}
	}
}
