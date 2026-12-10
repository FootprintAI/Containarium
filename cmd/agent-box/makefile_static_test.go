package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The release path must verify the shipped linux binary is static, not only
// the developer target (#3582).
func TestMakefile_ReleaseAgentBoxBuildRunsTheStaticGate(t *testing.T) {
	b, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	mk := string(b)
	recipe := func(target string) string {
		re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(target) + `:[^\n]*\n((?:\t[^\n]*\n|\n)*)`)
		m := re.FindStringSubmatch(mk)
		if m == nil {
			t.Fatalf("target %s not found", target)
		}
		return m[1]
	}
	all := recipe("build-agent-box-all")
	gated := false
	for _, line := range strings.Split(all, "\n") {
		if strings.Contains(line, "scripts/test-agent-box-static.sh") && strings.Contains(line, "-linux-amd64") {
			gated = true
		}
	}
	if !gated {
		t.Errorf("build-agent-box-all (used by build-release) does not run the static gate on the linux binary:\n%s", all)
	}
}

// The android-studio stack must download a current IDE archive; a stale pinned
// URL 404s and silently leaves the box without Android Studio (#4171).
func TestAndroidStudioStackUsesCurrentIDEArchiveURL(t *testing.T) {
	b, err := os.ReadFile("../../pkg/core/stacks/stacks.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Stacks []struct {
			ID          string   `yaml:"id"`
			PreInstall  []string `yaml:"pre_install"`
		} `yaml:"stacks"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, s := range doc.Stacks {
		if s.ID == "android-studio" {
			steps = s.PreInstall
		}
	}
	if len(steps) == 0 {
		t.Fatal("android-studio stack not found in stacks.yaml")
	}
	var url string
	for _, step := range steps {
		if strings.Contains(step, "android-studio") && strings.Contains(step, "wget") {
			url = step
		}
	}
	if url == "" {
		t.Fatal("android-studio stack has no IDE download step")
	}
	if strings.Contains(url, "2024.3.2.16") {
		t.Errorf("android-studio stack still pins the stale IDE archive URL: %s", url)
	}
	re := regexp.MustCompile(`ide-zips/([0-9]+(?:\.[0-9]+)+)/android-studio-([0-9]+(?:\.[0-9]+)+)-linux\.tar\.gz`)
	m := re.FindStringSubmatch(url)
	if m == nil {
		t.Fatalf("android-studio IDE download URL is not a versioned archive: %s", url)
	}
	if m[1] != m[2] {
		t.Errorf("android-studio IDE archive path/version mismatch: %s", url)
	}
}
