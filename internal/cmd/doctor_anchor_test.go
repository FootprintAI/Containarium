//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnchorOffHostStatus(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "anchors.jsonl")
	if err := os.WriteFile(present, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "none.jsonl")

	tests := []struct {
		name          string
		path, bucket  string
		tsa           string
		wantLocalOnly bool
	}{
		{"file only", present, "", "", true},
		{"blank settings count as unset", present, "  ", " ", true},
		{"bucket configured", present, "gs://b/p", "", false},
		{"tsa configured", present, "", "https://tsa.example.com", false},
		{"no anchor file means nothing to warn about", missing, "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := anchorOffHostStatus(tt.path, tt.bucket, tt.tsa).LocalOnly; got != tt.wantLocalOnly {
				t.Errorf("LocalOnly = %v, want %v", got, tt.wantLocalOnly)
			}
		})
	}
}

func TestPrintAnchorOffHost(t *testing.T) {
	var out bytes.Buffer
	printAnchorOffHost(&out, anchorOffHost{Path: "/x/anchors.jsonl", LocalOnly: true})
	got := out.String()
	for _, want := range []string{"advisory", "does not affect the exit code", "/x/anchors.jsonl", "only copy", "CONTAINARIUM_AUDIT_ANCHOR_BUCKET"} {
		if !strings.Contains(got, want) {
			t.Errorf("advisory missing %q:\n%s", want, got)
		}
	}

	out.Reset()
	printAnchorOffHost(&out, anchorOffHost{Path: "/x", LocalOnly: false})
	if out.Len() != 0 {
		t.Errorf("an anchor with an off-host copy should print nothing, got:\n%s", out.String())
	}
}

func TestPrintDoctorAnchorAdvisory_ReadsTheDaemonsVariables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "anchors.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONTAINARIUM_AUDIT_ANCHOR_PATH", path)
	t.Setenv("CONTAINARIUM_AUDIT_ANCHOR_BUCKET", "")
	t.Setenv("CONTAINARIUM_AUDIT_ANCHOR_TSA_URL", "")

	var out bytes.Buffer
	printDoctorAnchorAdvisory(&out)
	if !strings.Contains(out.String(), path) {
		t.Errorf("local-only anchor should warn, got:\n%s", out.String())
	}

	t.Setenv("CONTAINARIUM_AUDIT_ANCHOR_BUCKET", "gs://b/p")
	out.Reset()
	printDoctorAnchorAdvisory(&out)
	if out.Len() != 0 {
		t.Errorf("with a bucket configured nothing should print, got:\n%s", out.String())
	}
}
