package guardrail

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// All source here is synthetic, and every "personal" value is made up.

var fixedKey = []byte("0123456789abcdef0123456789abcdef")

// findingsFor reports one finding per occurrence of each value in text.
func findingsFor(id, text string, values ...string) []*pb.GuardrailFinding {
	var out []*pb.GuardrailFinding
	for _, v := range values {
		for at := 0; ; {
			i := strings.Index(text[at:], v)
			if i < 0 {
				break
			}
			start := utf8.RuneCountInString(text[:at+i])
			out = append(out, &pb.GuardrailFinding{
				UnitId: id, Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "EMAIL",
				Start: int32(start), End: int32(start + utf8.RuneCountInString(v)), // #nosec G115 -- small test source
			})
			at += i + len(v)
		}
	}
	return out
}

func redactOne(t *testing.T, id, text string, findings []*pb.GuardrailFinding) *RedactResult {
	t.Helper()
	res, err := Redact([]*pb.GuardrailTextUnit{{UnitId: id, Text: text}}, findings, DefaultPolicy(), fixedKey)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func restore(text string, v Vault) string {
	for tok, e := range v {
		text = strings.ReplaceAll(text, tok, e.Value)
	}
	return text
}

// program wraps data items and statements in a minimal fixed-format program.
func program(data, proc []string) string {
	lines := []string{
		"       IDENTIFICATION DIVISION.",
		"       PROGRAM-ID. DEMO.",
		"       DATA DIVISION.",
		"       WORKING-STORAGE SECTION.",
	}
	lines = append(lines, data...)
	lines = append(lines, "       PROCEDURE DIVISION.")
	lines = append(lines, proc...)
	lines = append(lines, "           STOP RUN.")
	return strings.Join(lines, "\n") + "\n"
}

// continuedNote is a VALUE literal continued onto a second line. The first
// part is filled to column 72, as a continued literal is.
func continuedNote(head, tail string) []string {
	first := `       01 WS-N PIC X(90) VALUE "`
	return []string{
		first + strings.Repeat("=", 72-len(first)-len(head)) + head,
		`      -    "` + tail + `".`,
	}
}

// fixedFormatCompilerEnv names the compiler command that compileRun uses. It is
// called as `<compiler> -x -o demo demo.cbl`. Unset, nothing is compiled and CI
// checks the column rules only.
const fixedFormatCompilerEnv = "GUARDRAIL_FIXED_FORMAT_COMPILER"

// compileRun compiles and runs src with the compiler named by
// fixedFormatCompilerEnv, and returns what it printed. ok is false when none
// is set, so nothing was compiled.
func compileRun(t *testing.T, src string) (out string, ok bool) {
	t.Helper()
	compiler, err := exec.LookPath(os.Getenv(fixedFormatCompilerEnv))
	if os.Getenv(fixedFormatCompilerEnv) == "" || err != nil {
		t.Logf("%s is not set to an installed compiler: compilation was not checked", fixedFormatCompilerEnv)
		return "", false
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "demo.cbl"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command(compiler, "-x", "-o", "demo", "demo.cbl")
	build.Dir = dir
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compiler: %v\n%s\n%s", err, b, src)
	}
	b, err := exec.Command(filepath.Join(dir, "demo")).CombinedOutput()
	if err != nil {
		t.Fatalf("run: %v\n%s", err, b)
	}
	return string(b), true
}

// checkColumns requires every marker to be whole on one line, and no line
// with a marker to have code past column 72. ident is the text allowed in
// columns 73-80.
func checkColumns(t *testing.T, text string, ident ...string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if len(line) <= 72 {
			continue
		}
		tail := line[72:]
		found := false
		for _, id := range ident {
			found = found || tail == id
		}
		if !found {
			t.Errorf("code past column 72: %q", line)
		}
	}
	if n, whole := strings.Count(text, "[["), len(placeholderRE.FindAllString(text, -1)); n != whole {
		t.Errorf("%d marker openings but %d whole markers:\n%s", n, whole, text)
	}
}

func noValueLeft(t *testing.T, text string, values ...string) {
	t.Helper()
	for _, v := range values {
		for i := 0; i+6 <= len(v); i++ {
			if strings.Contains(text, v[i:i+6]) {
				t.Errorf("part %q of an original value is visible:\n%s", v[i:i+6], text)
				return
			}
		}
	}
}

const (
	mailA = "jo@example.test"
	mailB = "kim.q@example.test"
)

// The written copy still compiles, prints the same once restored, and keeps
// its columns, wherever the marker lands.
func TestRedactFixedFormatColumns(t *testing.T) {
	cases := map[string]struct {
		data, proc []string
		values     []string
	}{
		"break between words": {
			data:   []string{`       01 WS-OWNER          PIC X(40) VALUE "jo@example.test".`},
			proc:   []string{`           DISPLAY WS-OWNER.`},
			values: []string{mailA},
		},
		"split a long literal": {
			proc:   []string{`           DISPLAY "Please write to jo@example.test about it today".`},
			values: []string{mailA},
		},
		"single quotes and doubled quotes": {
			proc:   []string{`           DISPLAY 'It''s jo@example.test''s turn, isn''t it, yes'.`},
			values: []string{mailA},
		},
		"two markers in one literal": {
			proc:   []string{`           DISPLAY "a jo@example.test b kim.q@example.test c".`},
			values: []string{mailA, mailB},
		},
		"two literals on one line": {
			proc:   []string{`           DISPLAY "jo@example.test" SPACE "kim.q@example.test".`},
			values: []string{mailA, mailB},
		},
		"comment line": {
			data:   []string{`      * Maintainer: jo@example.test, ask before changing this.`},
			proc:   []string{`           DISPLAY "X".`},
			values: []string{mailA},
		},
		"floating comment": {
			proc:   []string{`           DISPLAY "X".             *> owner jo@example.test`},
			values: []string{mailA},
		},
		"continued literal": {
			data:   continuedNote("send to jo@ex", "ample.test before the end of the month"),
			proc:   []string{`           DISPLAY WS-N.`},
			values: []string{"jo@ex"},
		},
		"continued literal, marker on the continuation": {
			data:   continuedNote("send the monthly repor", "t to jo@example.test before the end of the month"),
			proc:   []string{`           DISPLAY WS-N.`},
			values: []string{mailA},
		},
		"debug line": {
			proc:   []string{`      D    DISPLAY "trace for jo@example.test now ok".`, `           DISPLAY "X".`},
			values: []string{mailA},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			src := program(tc.data, tc.proc)
			want, _ := compileRun(t, src)
			res := redactOne(t, "src/demo.cbl", src, findingsFor("src/demo.cbl", src, tc.values...))
			if len(res.Unfit) != 0 {
				t.Fatalf("unfit: %v", res.Unfit)
			}
			got := res.Wiped["src/demo.cbl"]
			checkColumns(t, got)
			noValueLeft(t, got, tc.values...)
			compileRun(t, got)
			back := restore(got, res.Vault)
			if out, ok := compileRun(t, back); ok && out != want {
				t.Errorf("restored program prints %q, want %q\n%s", out, want, back)
			}
		})
	}
}

// A value continued over two lines is replaced whole, and restored whole.
func TestRedactFixedFormatValueAcrossContinuation(t *testing.T) {
	src := program(continuedNote("send to jo@ex", "ample.test before month end"), []string{`           DISPLAY WS-N.`})
	start := strings.Index(src, "jo@ex")
	end := strings.Index(src, "ample.test") + len("ample.test")
	res := redactOne(t, "demo.cbl", src, []*pb.GuardrailFinding{{
		UnitId: "demo.cbl", Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "EMAIL", Start: int32(start), End: int32(end), // #nosec G115 -- small test source
	}})
	got := res.Wiped["demo.cbl"]
	checkColumns(t, got)
	if strings.Contains(got, "jo@ex") || strings.Contains(got, "ample.test") {
		t.Errorf("part of the value is visible:\n%s", got)
	}
	for _, e := range res.Vault {
		if e.Value != mailA {
			t.Errorf("vault value %q, want %q", e.Value, mailA)
		}
	}
	want, _ := compileRun(t, src)
	back := restore(got, res.Vault)
	if out, ok := compileRun(t, back); ok && out != want {
		t.Errorf("restored program prints %q, want %q\n%s\n%s", out, want, got, back)
	}
}

// Columns 73-80 stay at column 73, whether the marker is longer or shorter
// than the value, and line endings are kept.
func TestRedactFixedFormatIdentificationArea(t *testing.T) {
	pad := func(code, ident string) string { return code + strings.Repeat(" ", 72-len(code)) + ident }
	long := "a.very.long.mailbox.name@example.test"
	for _, eol := range []string{"\n", "\r\n"} {
		src := strings.Join([]string{
			pad(`000100 IDENTIFICATION DIVISION.`, "DEMO0001"),
			pad(`000200 PROGRAM-ID. DEMO.`, "DEMO0002"),
			pad(`000300 PROCEDURE DIVISION.`, "DEMO0003"),
			pad(`000400     DISPLAY "jo@example.test".`, "DEMO0004"),
			pad(`000500     DISPLAY "`+long+`".`, "DEMO0005"),
			pad(`000600     STOP RUN.`, "DEMO0006"),
		}, eol) + eol
		res := redactOne(t, "demo.cob", src, findingsFor("demo.cob", src, mailA, long))
		got := res.Wiped["demo.cob"]
		checkColumns(t, got, "DEMO0001", "DEMO0002", "DEMO0003", "DEMO0004", "DEMO0005", "DEMO0006")
		noValueLeft(t, got, mailA, long)
		for _, id := range []string{"DEMO0004", "DEMO0005"} {
			found := false
			for _, l := range strings.Split(got, eol) {
				found = found || (len(l) == 80 && l[72:] == id)
			}
			if !found {
				t.Errorf("%s is not in columns 73-80:\n%s", id, got)
			}
		}
		if strings.Count(got, "\n") != strings.Count(got, eol) {
			t.Errorf("line endings changed: %q", got)
		}
		compileRun(t, got)
	}
}

// What cannot fit is not written at all, and says why without quoting it.
func TestRedactFixedFormatUnfit(t *testing.T) {
	longType := strings.Repeat("X", 60)
	for name, tc := range map[string]struct {
		src, value, typ string
	}{
		"marker longer than a line": {program(nil, []string{`           DISPLAY "jo@example.test".`}), mailA, longType},
		"finding in the sequence area": {
			strings.Replace(program(nil, []string{`           DISPLAY "X".`}), "       PROGRAM-ID", "555123 PROGRAM-ID", 1), "555123", "PHONE"},
		"hex literal":       {program(nil, []string{`           DISPLAY`, `           X"4A6F406578616D706C652E746573744A6F406578616D706C652E7465".`}), "4A6F406578", "ID"},
		"across statements": {program(nil, []string{`           DISPLAY "jo@example.test".`, `           DISPLAY "Y".`}), "example.test\".\n           DISPLAY", "ID"},
	} {
		t.Run(name, func(t *testing.T) {
			f := findingsFor("demo.cbl", tc.src, tc.value)
			f[0].Type = tc.typ
			res := redactOne(t, "demo.cbl", tc.src, f)
			if got, ok := res.Wiped["demo.cbl"]; ok {
				t.Fatalf("written anyway:\n%s", got)
			}
			if len(res.Unfit) != 1 || res.Unfit[0].GetUnitId() != "demo.cbl" {
				t.Fatalf("Unfit = %v", res.Unfit)
			}
			if strings.Contains(res.Unfit[0].GetDetail(), tc.value) {
				t.Errorf("detail quotes the value: %q", res.Unfit[0].GetDetail())
			}
			if len(res.Vault) != 0 {
				t.Errorf("vault holds values of a file that was not written: %d", len(res.Vault))
			}
		})
	}
}

// Everything that is not fixed-format source is written byte for byte as
// plain substitution writes it.
func TestRedactNotFixedFormatUnchanged(t *testing.T) {
	long := `           DISPLAY "Please write to jo@example.test about it today".`
	fixed := program(nil, []string{long})
	for name, tc := range map[string]struct{ id, src string }{
		"another language":         {"main.go", "// " + long + " and then some more text to pass column 72\n"},
		"no extension":             {"demo", fixed},
		"free directive":           {"demo.cbl", "       >>SOURCE FORMAT IS FREE\n" + fixed},
		"micro focus directive":    {"demo.cbl", "      $SET SOURCEFORMAT\"FREE\"\n" + fixed},
		"code from column 1":       {"demo.cbl", "identification division.\nprogram-id. demo.\nprocedure division.\n" + long + "\n"},
		"indented by four":         {"demo.cbl", "    MOVE A TO B\n" + long + "\n"},
		"free code past column 72": {"demo.cbl", "       MOVE ALPHA-ONE TO BETA-TWO-WITH-A-LONG-NAME-THAT-RUNS-PAST-COLUMNSEVENTYTWO\n" + long + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			f := findingsFor(tc.id, tc.src, mailA)
			res := redactOne(t, tc.id, tc.src, f)
			want := strings.ReplaceAll(tc.src, mailA, Token(fixedKey, pb.GuardrailKind_GUARDRAIL_KIND_PII, "EMAIL", mailA))
			if got := res.Wiped[tc.id]; got != want || len(res.Unfit) != 0 {
				t.Errorf("changed beyond substitution (unfit %v):\n%q\nwant\n%q", res.Unfit, got, want)
			}
		})
	}
}

// A line that still fits is plain substitution in fixed format too, and
// lines without a finding are never touched.
func TestRedactFixedFormatFittingLineUntouched(t *testing.T) {
	src := program([]string{"      * " + strings.Repeat("-", 90)}, []string{"\t    DISPLAY \"jo@example.test\"."})
	res := redactOne(t, "demo.cpy", src, findingsFor("demo.cpy", src, mailA))
	want := strings.ReplaceAll(src, mailA, Token(fixedKey, pb.GuardrailKind_GUARDRAIL_KIND_PII, "EMAIL", mailA))
	if got := res.Wiped["demo.cpy"]; got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

// A literal continued over three lines keeps its content, spaces included.
func TestRedactFixedFormatThreeLineLiteral(t *testing.T) {
	first := `       01 WS-N PIC X(150) VALUE "`
	cont := `      -    "`
	for _, gap := range []string{"", "      * a note between the parts\n"} {
		data := []string{
			first + strings.Repeat("=", 72-len(first)),
			gap + cont + "mail jo@example.test " + strings.Repeat("+", 72-len(cont)-21),
			cont + `end".`,
		}
		src := program(data, []string{`           DISPLAY WS-N.`})
		want, _ := compileRun(t, src)
		res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
		got := res.Wiped["demo.cbl"]
		checkColumns(t, got)
		noValueLeft(t, got, mailA)
		if out, ok := compileRun(t, restore(got, res.Vault)); ok && out != want {
			t.Errorf("restored program prints %q, want %q\n%s", out, want, got)
		}
	}
}

// A tab inside a literal cannot be laid out again without changing the value.
func TestRedactFixedFormatTabInLiteral(t *testing.T) {
	long := program(nil, []string{"           DISPLAY \"a\tb jo@example.test and some more words here\"."})
	line := "           DISPLAY \"a\tb jo@example.test\"."
	// Short enough to fit, but the identification area forces the line to
	// be written again.
	withIdent := program(nil, []string{line + strings.Repeat(" ", 72-len(line)-2) + "ID000001"})
	for _, src := range []string{long, withIdent} {
		tabUnfit(t, src)
	}
}

func tabUnfit(t *testing.T, src string) {
	t.Helper()
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
	if _, ok := res.Wiped["demo.cbl"]; ok || len(res.Unfit) != 1 {
		t.Errorf("want unfit, got %q", res.Wiped["demo.cbl"])
	}
}

// A wrapped floating comment stays a floating comment, which is a comment in
// free format too.
func TestRedactFixedFormatFloatingCommentStaysFloating(t *testing.T) {
	src := program(nil, []string{
		`           *> please send every question about this to jo@example.test`,
	})
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
	got := res.Wiped["demo.cbl"]
	checkColumns(t, got)
	if strings.Contains(got, "\n      *") {
		t.Errorf("turned into a column 7 comment:\n%s", got)
	}
	compileRun(t, got)
}

// Free-format code that runs over column 72 is not mistaken for code followed
// by an identification area.
func TestRedactFreeCodeOverColumn72Unchanged(t *testing.T) {
	for _, src := range []string{
		"       DISPLAY \"jo@example.test\" SPACE ALPHA-ONE SPACE BETA-TWO SPACE GAMMAX-THREE\n",
		"       DISPLAY \"jo@example.test\" SPACE ALPHA-ONE SPACE BETA-TWO SPACE GAMMA-33 TO X.\n",
	} {
		res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
		want := strings.ReplaceAll(src, mailA, Token(fixedKey, pb.GuardrailKind_GUARDRAIL_KIND_PII, "EMAIL", mailA))
		if got := res.Wiped["demo.cbl"]; got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

// Every literal length and position compiles, keeps its columns and restores
// to the same output.
func TestRedactFixedFormatSweep(t *testing.T) {
	var proc []string
	for before := 0; before <= 45; before += 3 {
		for _, after := range []int{0, 1, 7, 13} {
			lit := strings.Repeat("a ", before/2) + mailA + strings.Repeat("z", after)
			for _, line := range []string{
				`           DISPLAY "` + lit + `".`,
				`           DISPLAY SPACE "` + mailB + `" "` + strings.Repeat("y", after+1) + `".`,
				`           DISPLAY "` + strings.Repeat("w", before+1) + `" "` + mailB + `".`,
			} {
				// The source itself must end by column 72.
				if len(line) <= 72 {
					proc = append(proc, line)
				}
			}
		}
	}
	src := program(nil, proc)
	want, _ := compileRun(t, src)
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA, mailB))
	if len(res.Unfit) != 0 {
		t.Fatalf("unfit: %v", res.Unfit)
	}
	got := res.Wiped["demo.cbl"]
	checkColumns(t, got)
	noValueLeft(t, got, mailA, mailB)
	compileRun(t, got)
	if out, ok := compileRun(t, restore(got, res.Vault)); ok && out != want {
		t.Errorf("restored program prints %q, want %q", out, want)
	}
}

// Restoring a value longer than its marker still ends by column 72, when a
// continued literal was laid out again.
func TestRedactFixedFormatRestoreLongerThanMarker(t *testing.T) {
	long := "a.rather.long.mailbox.name@example.test"
	first := `       01 WS-NAME-OF-THE-NOTE-FIELD PIC X(90) VALUE "`
	src := program([]string{
		first + strings.Repeat("=", 72-len(first)),
		`      -    "` + long + ` and more words".`,
	}, []string{`           DISPLAY WS-NAME-OF-THE-NOTE-FIELD.`})
	want, _ := compileRun(t, src)
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, long))
	got := res.Wiped["demo.cbl"]
	checkColumns(t, got)
	back := restore(got, res.Vault)
	checkColumns(t, back)
	if out, ok := compileRun(t, back); ok && out != want {
		t.Errorf("restored program prints %q, want %q\n%s", out, want, back)
	}
}

func TestHasFixedFormatExtension(t *testing.T) {
	t.Setenv(FixedFormatExtensionsEnv, "")
	for ext, want := range map[string]bool{".cbl": true, ".COB": true, ".cpy": true, ".go": false, ".src": false, "": false} {
		if got := hasFixedFormatExtension(ext); got != want {
			t.Errorf("%q = %v, want %v", ext, got, want)
		}
	}
	t.Setenv(FixedFormatExtensionsEnv, " .src, .INC ,bad,")
	for ext, want := range map[string]bool{".src": true, ".inc": true, "bad": false, ".go": false, ".cbl": true} {
		if got := hasFixedFormatExtension(ext); got != want {
			t.Errorf("with the variable set, %q = %v, want %v", ext, got, want)
		}
	}
}
