package guardrailhook

import (
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
)

func replacementMark(literal, label, replacement string) guardrailtest.Mark {
	m := designatedMark(literal, label)
	m.Replacement = replacement
	return m
}

// A finding that carries replacement text is written as that text followed by
// the marker inside a comment; without one, the marker alone.
func TestDesignated_ReplacementIsWrittenWithTheMarkerInAComment(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = designatedEngine(replacementMark("BODY-FOO", "Foo.run", "return 0;"))
	})
	got := redactedContent(t, fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "class Foo { BODY-FOO }")))
	if strings.Contains(got, "BODY-FOO") {
		t.Fatalf("the original body is still there: %s", got)
	}
	marker := designatedMarker(t, got)
	if !strings.Contains(got, "return 0; /* "+marker+" */") {
		t.Errorf("want the replacement followed by the marker in a comment, got %s", got)
	}

	plain, _ := newHandler(t, func(c *Config) { c.Engine = designatedEngine(designatedMark("BODY-FOO", "Foo.run")) })
	bare := redactedContent(t, fire(t, plain, evPost, readIn("s1", "/w/Foo.java", "", "class Foo { BODY-FOO }")))
	if strings.Contains(bare, "return 0;") || strings.Contains(bare, "/*") {
		t.Errorf("no replacement must give the marker alone, got %s", bare)
	}
}

// A span over several lines is written once, like a marker is: the replacement
// then the marker in a comment, in place of all of the span's lines.
func TestDesignated_MultiLineReplacementIsWrittenOnce(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = designatedEngine(replacementMark("L1\nL2\nL3", "Foo.run", "return 0;"))
	})
	got := redactedContent(t, fire(t, h, evPost, readIn("s1", "/w/Foo.java", "", "a\nL1\nL2\nL3\nb")))
	if strings.Count(got, "return 0;") != 1 || !strings.Contains(got, `a\nreturn 0; /* `) || !strings.Contains(got, ` */\nb`) {
		t.Errorf("want the replacement and marker between a and b, got %s", got)
	}
	for _, gone := range []string{"L1", "L2", "L3"} {
		if strings.Contains(got, gone) {
			t.Errorf("%s survived: %s", gone, got)
		}
	}
}

func TestSessionContext_ExplainsAStandInBody(t *testing.T) {
	if !strings.Contains(sessionContext, "stand-in") {
		t.Errorf("the session context must say that a body followed by a marker comment is a stand-in whose value is not real")
	}
}
