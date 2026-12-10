package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintCreateWarnings(t *testing.T) {
	var none bytes.Buffer
	printCreateWarnings(&none, nil)
	if none.Len() != 0 {
		t.Errorf("no warnings must print nothing, got %q", none.String())
	}
	var b bytes.Buffer
	printCreateWarnings(&b, []string{`stack "x" pre-install step 7 of 11 failed (wget): exit status 8`})
	for _, want := range []string{"WARNING", "pre-install step 7", "exit status 8"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("output %q missing %q", b.String(), want)
		}
	}
}
