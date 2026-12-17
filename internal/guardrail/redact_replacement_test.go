package guardrail

import (
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A finding may carry the text to write instead of a bare placeholder. The
// placeholder stays, inside a comment, so its rules still apply.
func TestRedact_ReplacementIsWrittenWithThePlaceholderInAComment(t *testing.T) {
	text := "class C { int f() { return 73; } }"
	body := "return 73;"
	start := strings.Index(text, body)
	finding := func(from, to int, replacement string) *pb.GuardrailFinding {
		return &pb.GuardrailFinding{UnitId: "C.java", Start: int32(from), End: int32(to), // #nosec G115 -- test fixture
			Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "DESIGNATED_METHOD_BODY:C#f", Confidence: 1, Replacement: replacement}
	}
	units := []*pb.GuardrailTextUnit{{UnitId: "C.java", Text: text}}
	redact := func(fs ...*pb.GuardrailFinding) string {
		t.Helper()
		res, err := Redact(units, fs, &pb.GuardrailPolicy{}, []byte("test-key"))
		if err != nil {
			t.Fatal(err)
		}
		return res.Wiped["C.java"]
	}

	tests := []struct {
		name     string
		findings []*pb.GuardrailFinding
		want     []string
		not      []string
	}{
		{"replacement, then the placeholder in a comment",
			[]*pb.GuardrailFinding{finding(start, start+len(body), "return 0;")},
			[]string{"{ return 0; /* [[DESIGNATED_METHOD_BODY:C#f:", "]] */ }"}, []string{"73"}},
		{"no replacement: the placeholder alone, as before",
			[]*pb.GuardrailFinding{finding(start, start+len(body), "")},
			[]string{"{ [[DESIGNATED_METHOD_BODY:C#f:"}, []string{"73", "return 0;", "/*"}},
		{"overlapping findings merge and fall back to the placeholder",
			[]*pb.GuardrailFinding{finding(start, start+len(body), "return 0;"), finding(start+2, start+len(body), "return 1;")},
			[]string{"{ [[DESIGNATED_METHOD_BODY:C#f:"}, []string{"73", "return 0;", "return 1;", "/*"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := redact(tt.findings...)
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in %q", w, got)
				}
			}
			for _, n := range tt.not {
				if strings.Contains(got, n) {
					t.Errorf("unexpected %q in %q", n, got)
				}
			}
		})
	}
}
