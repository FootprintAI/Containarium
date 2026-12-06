package server

import (
	"fmt"
	"strings"
	"testing"
)

func TestLogSentryObjectGap(t *testing.T) {
	var lines []string
	logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }

	if !logSentryObjectGap(logf, true, "") {
		t.Fatal("armed sentry with no object must warn")
	}
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "WARNING:") ||
		!strings.Contains(lines[0], "CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT=embedded") {
		t.Fatalf("warning does not name the fix: %q", lines)
	}

	lines = nil
	if logSentryObjectGap(logf, false, "") || logSentryObjectGap(logf, true, "embedded") {
		t.Fatal("must stay silent when the sentry is off or an object is named")
	}
	if len(lines) != 0 {
		t.Fatalf("unexpected output: %q", lines)
	}
}
