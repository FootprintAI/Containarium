package guardrail

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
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
// Adding to an allow-list below is a reviewed change: say in the PR why the
// entry is not a detector.

// findingBuilders may construct a GuardrailFinding: the test-support
// scripted engine and the flag-gated mock (`guardrail engine serve --mock`),
// which flags only its documented marker strings.
var findingBuilders = map[string]bool{
	"internal/guardrail/guardrailtest/engine.go": true,
	"internal/guardrail/engine_mock.go":          true,
}

// scanImplementers may declare Scan(...) (*GuardrailScanResponse, error):
// the gRPC client, the scripted and mock engines, and the RPC adapter that
// serves the mock.
var scanImplementers = map[string]bool{
	"internal/guardrail/engine.go":               true,
	"internal/guardrail/engine_mock.go":          true,
	"internal/guardrail/guardrailtest/engine.go": true,
	"internal/cmd/guardrail_engine.go":           true,
}

// structuralRegexps are the regular expressions allowed in the guarded
// packages, by file and variable name. None of them looks for sensitive
// content.
var structuralRegexps = map[string]bool{
	"internal/guardrail/redact.go placeholderRE":        true, // a placeholder this flow wrote
	"internal/guardrailhook/scan.go markerRE":           true, // the same placeholder, in the hook
	"internal/guardraildropin/coverage.go versionRE":    true, // a client version string
	"internal/guardrailpolicy/validate.go keyIDPattern": true, // a signer key id
	"internal/modelgateway/keyowner.go keyOwnerIDRE":    true, // a key owner id
	"internal/modelgateway/providers.go providerNameRE": true, // a provider name
	// The gateway's no-policy baseline table (#2736). It is a rule list and
	// is removed by the second half of #3952; until then it is the one
	// tolerated exception, and nothing may be added beside it.
	"internal/guardrail/baseline.go baselineRules": true,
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
	for _, top := range []string{"internal", "cmd"} {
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
