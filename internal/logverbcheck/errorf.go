package logverbcheck

// The fmt.Errorf ratchet (#3988, slice 3 of #3787). An error built with a bare
// %s of a tenant value puts that value, control bytes and all, into whatever log
// line later prints the error. Matching by name is not enough here: many tenant
// values in the server are called "name" or "id". So under internal/server and
// internal/gateway every %s in a fmt.Errorf is reported, and each one that is
// deliberately left must be listed with how many times it occurs and why.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// ErrorfDirs are the trees the ratchet covers, from the repo root.
var ErrorfDirs = []string{"internal/server", "internal/gateway"}

// ErrorfAllowance is a deliberately unquoted %s: how many times the same
// argument expression is formatted that way in one file, and why that is safe.
type ErrorfAllowance struct {
	Count int
	Why   string
}

// CheckErrorfFile reports each fmt.Errorf argument formatted with %s, and each
// tenant-named one formatted with %v. File-local constants and values already
// passed through strconv.Quote* or escapeControl are not reported.
func CheckErrorfFile(fset *token.FileSet, file *ast.File) []Finding {
	var out []Finding
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Errorf" {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "fmt" {
			return true
		}
		format, ok := constString(call.Args[0])
		if !ok {
			return true
		}
		args := call.Args[1:]
		for _, u := range verbUses(format) {
			if u.arg >= len(args) {
				continue
			}
			arg := args[u.arg]
			switch {
			case u.verb == 's' && !isConstant(arg) && !isQuoted(arg):
			case u.verb == 'v' && tenantValued(arg):
			default:
				continue
			}
			out = append(out, Finding{fset.Position(arg.Pos()), exprString(fset, arg), "%" + string(u.verb), "errorf"})
		}
		return true
	})
	return out
}

func isConstant(e ast.Expr) bool {
	if _, ok := e.(*ast.BasicLit); ok {
		return true
	}
	id, ok := e.(*ast.Ident)
	return ok && id.Obj != nil && id.Obj.Kind == ast.Con
}

func isQuoted(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name == "escapeControl"
	case *ast.SelectorExpr:
		pkg, ok := f.X.(*ast.Ident)
		return ok && pkg.Name == "strconv" && strings.HasPrefix(f.Sel.Name, "Quote")
	}
	return false
}

// CheckErrorfTree runs the ratchet over ErrorfDirs under root. It returns one
// message per mismatch with the allowlist and the number of files scanned.
func CheckErrorfTree(root string, allow map[string]ErrorfAllowance) (problems []string, scanned int, err error) {
	found := map[string]int{}
	where := map[string][]string{}
	for _, dir := range ErrorfDirs {
		err = filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			scanned++
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, f := range CheckErrorfFile(fset, file) {
				key := filepath.ToSlash(rel) + ":" + f.Expr
				found[key]++
				where[key] = append(where[key], fmt.Sprintf("line %d", f.Pos.Line))
			}
			return nil
		})
		if err != nil {
			return nil, scanned, err
		}
	}
	problems = diffErrorfAllowlist(found, allow)
	for i, p := range problems {
		for key, lines := range where {
			if strings.HasPrefix(p, key+" ") {
				problems[i] = p + " (" + strings.Join(lines, ", ") + ")"
			}
		}
	}
	return problems, scanned, nil
}

func diffErrorfAllowlist(found map[string]int, allow map[string]ErrorfAllowance) []string {
	var out []string
	for key, n := range found {
		if want := allow[key].Count; n > want {
			out = append(out, fmt.Sprintf("%s : %d unquoted use(s) in fmt.Errorf, %d allowed; use %%q for a tenant value, or add an allowlist entry saying why it is safe (#3988)", key, n, want))
		}
	}
	for key, a := range allow {
		if n := found[key]; n < a.Count {
			out = append(out, fmt.Sprintf("%s : allowlist expects %d use(s), found %d; lower or remove the entry", key, a.Count, n))
		}
	}
	sort.Strings(out)
	return out
}
