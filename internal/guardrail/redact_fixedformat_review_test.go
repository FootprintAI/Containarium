package guardrail

import (
	"strings"
	"testing"
)

// Layouts that cannot be laid out safely. All values are made up.

func wantUnfit(t *testing.T, src string, values ...string) {
	t.Helper()
	wantUnfitType(t, "EMAIL", src, values...)
}

func wantUnfitType(t *testing.T, typ, src string, values ...string) {
	t.Helper()
	f := findingsFor("demo.cbl", src, values...)
	if len(f) == 0 {
		t.Fatal("the test source does not hold the value")
	}
	for _, x := range f {
		x.Type = typ
	}
	res := redactOne(t, "demo.cbl", src, f)
	if got, ok := res.Wiped["demo.cbl"]; ok || len(res.Unfit) != 1 || len(res.Vault) != 0 {
		t.Errorf("want the file refused, got %d unfit, %d vaulted, written:\n%s", len(res.Unfit), len(res.Vault), got)
	}
}

// A finding that begins in columns 1-7 of a continuation line is not layout:
// no part of it may be left behind.
func TestRedactFixedFormatFindingInContinuationSequenceArea(t *testing.T) {
	wantUnfit(t, program(nil, []string{`           MOVE 12`, `555123-4567 TO A.`}), "555123-4567")
	first := `       01 A PIC X(90) VALUE "`
	wantUnfit(t, program([]string{first + strings.Repeat("=", 72-len(first)), `555123-    "4567".`}, nil), `555123-    "4567`)
}

// Nor is it layout when the finding stops there: a value that ends in columns
// 1-7 of a continuation line, or at its reopening quote, is refused.
func TestRedactFixedFormatFindingEndsInContinuationSequenceArea(t *testing.T) {
	first := `           DISPLAY "`
	src := program(nil, []string{first + strings.Repeat("=", 72-len(first)-7) + "02-2345", `678901-    "6789 x".`})
	for _, end := range []string{"6", "678901", "678901-", `678901-    "`} {
		from := strings.Index(src, "02-2345")
		to := strings.Index(src, "\n678901") + 1 + len(end)
		wantUnfit(t, src, src[from:to])
	}
	// One character into the continued text, the columns between are layout.
	from := strings.Index(src, "02-2345")
	value := src[from : strings.Index(src, `"6789 x"`)+2]
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, value))
	if len(res.Unfit) != 0 {
		t.Fatalf("unfit: %v", res.Unfit)
	}
	for _, e := range res.Vault {
		if e.Value != "02-23456" {
			t.Errorf("vault value %q", e.Value)
		}
	}
}

// A literal alone on a deeply indented line moves left to area B instead of
// being refused.
func TestRedactFixedFormatDeeplyIndentedLiteralMovesLeft(t *testing.T) {
	src := program(nil, []string{
		`           DISPLAY`,
		strings.Repeat(" ", 49) + `"id jo@example.test".`,
	})
	want, _ := compileRun(t, src)
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
	if len(res.Unfit) != 0 {
		t.Fatalf("unfit: %v", res.Unfit)
	}
	got := res.Wiped["demo.cbl"]
	checkColumns(t, got)
	if !strings.Contains(got, "\n           \"id [[") || strings.Contains(got, "&") {
		t.Errorf("want the whole literal at column 12:\n%s", got)
	}
	if out, ok := compileRun(t, restore(got, res.Vault)); ok && out != want {
		t.Errorf("restored program prints %q, want %q", out, want)
	}
}

// A comment directly after code is still a comment: its words never become
// code, and neither does the tail of an SQL comment.
func TestRedactFixedFormatCommentNeverBecomesCode(t *testing.T) {
	wantUnfit(t, program(nil, []string{`           DISPLAY A.*> off xxxxxxxxxxxxx jo@example.test ADD 5 TO A.`}), mailA)
	wantUnfit(t, program(nil, []string{
		`           EXEC SQL`,
		`              SELECT 1 -- ask jo@example.test before DELETE FROM T`,
		`           END-EXEC.`,
	}), mailA)
}

// Only a plain alphanumeric literal is split: the terminator of a Z literal
// would end up inside the value, and other prefixes are not handled.
func TestRedactFixedFormatPrefixedLiteralNotSplit(t *testing.T) {
	for _, prefix := range []string{"Z", "N", "z"} {
		wantUnfit(t, program(nil, []string{
			`           MOVE`,
			`           ` + prefix + `"jo@example.test abcdefg abcdefg abcdefg abcdefg abcdefg"`,
			`           TO A.`,
		}), mailA)
	}
}

// The marker written is never divided, whatever the engine calls its type,
// and is refused when its type would not survive in fixed-format source.
func TestRedactFixedFormatMarkerOfAnyType(t *testing.T) {
	src := program(nil, []string{`           DISPLAY "xxxxxxxxxxxxabcdefg abcdefg  jo@example.test".`})
	for _, typ := range []string{"email-address", "person.Email"} {
		f := findingsFor("demo.cbl", src, mailA)
		f[0].Type = typ
		res := redactOne(t, "demo.cbl", src, f)
		got := res.Wiped["demo.cbl"]
		tok := Token(fixedKey, f[0].Kind, typ, mailA)
		if !strings.Contains(got, tok) {
			t.Errorf("marker %s is not whole:\n%s", tok, got)
		}
		checkColumns(t, restore(got, res.Vault))
		compileRun(t, restore(got, res.Vault))
	}
	for _, typ := range []string{"email address", `a"b`, "a'b", "a*>b", "a\nb"} {
		wantUnfitType(t, typ, src, mailA)
	}
}

// Free-format code that looks fixed is not reordered or given indicators.
func TestRedactFreeFormatLookingFixedNotDamaged(t *testing.T) {
	// An operand past column 72 is not an identification field.
	line := `           DISPLAY "mail jo@example.test about this today or tomorr" A`
	for _, tail := range []string{"B", "TOTAL", "WS-100", "X1"} {
		wantUnfit(t, program(nil, []string{line + strings.Repeat(" ", 72-len(line)) + tail}), mailA)
	}
	// A verb starting in column 7 is not a debugging line.
	for _, verb := range []string{"DISPLAY", "DIVIDE", "DELETE"} {
		src := program(nil, []string{`      ` + verb + ` "please write to jo@example.test about it today".`})
		res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
		want := strings.ReplaceAll(src, mailA, Token(fixedKey, findingsFor("demo.cbl", src, mailA)[0].Kind, "EMAIL", mailA))
		if got := res.Wiped["demo.cbl"]; got != want {
			t.Errorf("%s: got\n%s\nwant\n%s", verb, got, want)
		}
	}
	// A "*>" comment in column 7 stays one on every line.
	src := program(nil, []string{`      *> send every question about this program to jo@example.test`})
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
	got := res.Wiped["demo.cbl"]
	checkColumns(t, got)
	for _, l := range strings.Split(got, "\n") {
		if strings.HasPrefix(l, "      *") && !strings.HasPrefix(l, "      *> ") {
			t.Errorf("comment line without its *> lead: %q", l)
		}
	}
	compileRun(t, got)
}

// "&" is only written where a concatenation is known to be allowed.
func TestRedactFixedFormatNoConcatenationWhereNotAllowed(t *testing.T) {
	lit := `"jo@example.test abcdefg abcdefg abcdefg abcdefg abcdefg"`
	for name, proc := range map[string][]string{
		"MOVE ALL":  {`           MOVE ALL`, `           ` + lit, `               TO A.`},
		"VALUE ALL": {`       01 A PIC X(99) VALUE ALL`, `           ` + lit + `.`},
		"CALL":      {`           CALL`, `           ` + lit + `.`},
		"EXEC SQL": {
			`           EXEC SQL`,
			`              INSERT INTO T VALUES (`,
			`              ` + lit,
			`           ) END-EXEC.`,
		},
		"EXEC SQL, MOVE before": {
			`           EXEC SQL MOVE`,
			`           ` + lit,
			`           END-EXEC.`,
		},
	} {
		t.Run(name, func(t *testing.T) { wantUnfit(t, program(nil, proc), mailA) })
	}
	// The literal on its own line after VALUE is the ordinary case.
	src := program([]string{`       01 A PIC X(90) VALUE`, `           ` + lit + `.`}, []string{`           DISPLAY A.`})
	want, _ := compileRun(t, src)
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
	checkColumns(t, res.Wiped["demo.cbl"])
	if out, ok := compileRun(t, restore(res.Wiped["demo.cbl"], res.Vault)); ok && out != want {
		t.Errorf("restored program prints %q, want %q", out, want)
	}
}

// Only the marker that is written is vaulted.
func TestRedactFixedFormatVaultHoldsOnlyWrittenMarkers(t *testing.T) {
	src := program(nil, []string{"           DISPLAY \"a\tb\"."})
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, "a\tb"))
	if len(res.Vault) != 1 {
		t.Errorf("vault holds %d entries, want 1: %v", len(res.Vault), res.Vault)
	}
}

// One operand past column 72 that looks like an identification field is not
// enough: a file that uses columns 73-80 does so on most lines.
func TestRedactFreeFormatLoneIdentLikeOperand(t *testing.T) {
	line := `           DISPLAY "mail jo@example.test about this today or tomorr" A`
	wantUnfit(t, program(nil, []string{line + strings.Repeat(" ", 72-len(line)) + "WS001"}), mailA)
}

// "EXEC" inside a literal does not open an EXEC block.
func TestRedactFixedFormatExecInLiteral(t *testing.T) {
	src := program(nil, []string{
		`           DISPLAY "we EXEC it".`,
		`           DISPLAY "Please write to jo@example.test about it today".`,
	})
	res := redactOne(t, "demo.cbl", src, findingsFor("demo.cbl", src, mailA))
	if len(res.Unfit) != 0 {
		t.Fatalf("unfit: %v", res.Unfit)
	}
	checkColumns(t, res.Wiped["demo.cbl"])
	compileRun(t, res.Wiped["demo.cbl"])
}
