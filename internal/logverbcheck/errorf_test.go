package logverbcheck

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestCheckErrorfFile(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string // argument expressions reported
	}{
		{"a tenant field with %s", `_ = fmt.Errorf("user %s not found", username)`, []string{"username"}},
		{"the quoted form passes", `_ = fmt.Errorf("user %q not found", username)`, nil},
		{"any value with %s, whatever its name", `_ = fmt.Errorf("box %s gone", name)`, []string{"name"}},
		{"a getter", `_ = fmt.Errorf("box %s", req.GetUsername())`, []string{"req.GetUsername()"}},
		{"%v of a tenant field", `_ = fmt.Errorf("user %v", req.Username)`, []string{"req.Username"}},
		{"%v of an error is fine", `_ = fmt.Errorf("start: %v", err)`, nil},
		{"%w is fine", `_ = fmt.Errorf("start %q: %w", name, err)`, nil},
		{"an already-quoted value", `_ = fmt.Errorf("box %s", strconv.Quote(name))`, nil},
		{"a file-local constant", `_ = fmt.Errorf("mode %s", fixed)`, nil},
		{"status.Errorf is out of scope", `_ = status.Errorf(codes.NotFound, "user %s", username)`, nil},
	} {
		src := "package p\nconst fixed = \"x\"\nfunc f() {\n" + tc.body + "\n}\n"
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "x.go", src, 0)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, f := range CheckErrorfFile(fset, file) {
			got = append(got, f.Expr)
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: reported %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDiffErrorfAllowlist(t *testing.T) {
	found := map[string]int{"a.go:name": 2, "a.go:mode": 1}
	allow := map[string]ErrorfAllowance{"a.go:name": {Count: 1, Why: "x"}, "a.go:mode": {Count: 1, Why: "x"}, "b.go:gone": {Count: 1, Why: "x"}}
	problems := strings.Join(diffErrorfAllowlist(found, allow), "\n")
	for _, want := range []string{"a.go:name", "b.go:gone"} {
		if !strings.Contains(problems, want) {
			t.Errorf("missing a problem for %s in:\n%s", want, problems)
		}
	}
	if strings.Contains(problems, "a.go:mode") {
		t.Errorf("an exact match was reported:\n%s", problems)
	}
}
