package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCaddyModulesInSyncWithMakefile guards the one place #1617's pre-built
// Caddy release asset can silently drift from dnsProviderModules: the
// Makefile's build-caddy target hardcodes its own `--with` list (make has
// no clean way to call back into this package), so nothing else catches a
// provider added to one but not the other — the release binary would ship
// missing a module, and the gap would only surface as a live "unknown
// module" failure the way #1617 itself was filed after (Containarium-cloud
// #1351).
func TestCaddyModulesInSyncWithMakefile(t *testing.T) {
	root, err := repoRootForCaddyMakefileTest()
	if err != nil {
		t.Fatalf("locate repo root: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	makefile := string(data)

	if idx := strings.Index(makefile, "\nCADDY_VERSION="); idx >= 0 {
		line := makefile[idx+1:]
		if nl := strings.IndexByte(line, '\n'); nl >= 0 {
			line = line[:nl]
		}
		makefileVersion := strings.TrimPrefix(line, "CADDY_VERSION=")
		if makefileVersion != CaddyVersion {
			t.Errorf("Makefile's CADDY_VERSION=%s does not match app.CaddyVersion=%s", makefileVersion, CaddyVersion)
		}
	} else {
		t.Error("Makefile has no CADDY_VERSION= line — did the pin get renamed or removed?")
	}

	target := extractMakeTarget(makefile, "build-caddy:")
	if target == "" {
		t.Fatal("Makefile has no build-caddy: target — did it get renamed or removed?")
	}

	for _, mod := range AllDNSProviderModules() {
		if !strings.Contains(target, mod) {
			t.Errorf("Makefile's build-caddy target is missing --with %s (present in dnsProviderModules but not baked into the release binary)", mod)
		}
	}

	// Catch drift in the other direction too: a module the Makefile still
	// lists but that was removed from dnsProviderModules would silently keep
	// shipping in every release forever.
	sawL4, sawCoraza := false, false
	for _, mod := range extractWithModules(target) {
		base, version, pinned := strings.Cut(mod, "@")
		if base == "github.com/corazawaf/coraza-caddy/v2" {
			sawCoraza = true
			if version != "$(CORAZA_CADDY_VERSION)" {
				t.Errorf("Makefile's build-caddy lists --with %s; want it pinned to $(CORAZA_CADDY_VERSION)", mod)
			}
			continue
		}
		if base == "github.com/mholt/caddy-l4" {
			sawL4 = true
			// Not a DNS provider module; always present by design. It must be
			// pinned: an unpinned plugin floats to its newest release, and one
			// that needs a newer Caddy than CADDY_VERSION fails the release
			// build (#3714).
			if !pinned || version == "" {
				t.Errorf("Makefile's build-caddy lists --with %s without a version; an unpinned plugin breaks the release build whenever it moves ahead of CADDY_VERSION (#3714)", mod)
			}
			continue
		}
		found := false
		for _, want := range AllDNSProviderModules() {
			if base == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Makefile's build-caddy target has --with %s, which is no longer in dnsProviderModules — remove it or re-add the provider", mod)
			continue
		}
		// DNS provider plugins float the same way caddy-l4 did: v0.141.1's
		// release build failed when caddy-dns/azure v0.7.0 started requiring
		// Caddy v2.11.9 (CADDY_VERSION is v2.11.4). Every plugin is pinned.
		if !pinned || version == "" {
			t.Errorf("Makefile's build-caddy lists --with %s without a version; an unpinned plugin breaks the release build whenever it moves ahead of CADDY_VERSION (#3714)", mod)
		}
	}
	// The release asset is built from the same Caddy source as the images, which
	// pin golang.org/x/net past the golang.org/x/net/html advisory (#3579). Without
	// --replace the asset takes whatever x/net Caddy's go.mod resolves, and no
	// image scan covers it.
	if !strings.Contains(target, "--replace golang.org/x/net=golang.org/x/net@$(CADDY_XNET_VERSION)") {
		t.Error("Makefile's build-caddy has no --replace golang.org/x/net=golang.org/x/net@$(CADDY_XNET_VERSION) pin; the release asset would float to Caddy's resolved x/net (#3579)")
	}
	if !strings.Contains(makefile, "\nCADDY_XNET_VERSION=v") {
		t.Error("Makefile has no CADDY_XNET_VERSION=v... line; build-caddy references it to pin golang.org/x/net (#3579)")
	}
	// The pin must move with the image builds' x/net pins: the release asset
	// sat at v0.62.0 after the images moved to v0.64.0 for GO-2026-7051/7052
	// (#4214, #4234), and the asset's own scan does not catch an advisory
	// Trivy's database does not list yet (#3579).
	makefileXnet := makeVariable(makefile, "CADDY_XNET_VERSION")
	for _, dockerfile := range []string{"images/sshpiper/Dockerfile", "images/slides-agent/Dockerfile"} {
		df, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dockerfile)))
		if err != nil {
			t.Fatalf("read %s: %v", dockerfile, err)
		}
		pins := xnetReplaceVersions(string(df))
		if len(pins) == 0 {
			t.Errorf("%s has no golang.org/x/net replace pin; this test reads it to keep CADDY_XNET_VERSION in step", dockerfile)
		}
		for _, pin := range pins {
			if pin != makefileXnet {
				t.Errorf("Makefile's CADDY_XNET_VERSION=%s, but %s pins golang.org/x/net@%s; move them together (#3579)", makefileXnet, dockerfile, pin)
			}
		}
	}
	if !strings.Contains(makefile, "\nCADDY_L4_VERSION=v") {
		t.Error("Makefile has no CADDY_L4_VERSION=v... line; build-caddy references it to pin caddy-l4 (#3714)")
	}
	// The release asset is the ingress Caddy: without coraza-caddy in it the
	// ingress WAF cannot be switched on (#4053).
	if !sawCoraza {
		t.Error("Makefile's build-caddy target has no --with github.com/corazawaf/coraza-caddy/v2")
	}
	for _, pin := range []string{"CORAZA_CADDY_VERSION=" + CorazaCaddyVersion, "CADDY_L4_VERSION=" + CaddyL4Version} {
		if !strings.Contains(makefile, "\n"+pin+"\n") {
			t.Errorf("Makefile has no %s line", pin)
		}
	}
	xcaddyEnv, err := os.ReadFile(filepath.Join(root, "scripts", "xcaddy-version.env"))
	if err != nil {
		t.Fatalf("read xcaddy-version.env: %v", err)
	}
	if want := "\nXCADDY_VERSION=" + strings.TrimPrefix(XcaddyVersion, "v") + "\n"; !strings.Contains(string(xcaddyEnv), want) {
		t.Errorf("scripts/xcaddy-version.env does not match app.XcaddyVersion=%s", XcaddyVersion)
	}
	if !sawL4 {
		t.Error("Makefile's build-caddy target has no --with github.com/mholt/caddy-l4 (SNI passthrough needs it)")
	}
}

// extractMakeTarget returns the recipe lines of a Makefile target (the
// lines between its "name:" header and the next non-indented, non-comment
// line), or "" if not found. Deliberately simple text scanning — this test
// only needs to know what --with flags one target contains, not a full
// Makefile parse.
func extractMakeTarget(makefile, header string) string {
	idx := strings.Index(makefile, "\n"+header)
	if idx == -1 {
		return ""
	}
	// Skip the "\n" + the header line itself, to the recipe body.
	rest := makefile[idx+1+len(header):]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[nl+1:]
	}
	lines := strings.Split(rest, "\n")
	var out strings.Builder
	for _, line := range lines {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			break // next target/section started
		}
		out.WriteString(line)
		out.WriteString("\n")
	}
	return out.String()
}

// makeVariable returns the value of a top-level `NAME=value` Makefile line,
// or "" if there is none.
func makeVariable(makefile, name string) string {
	idx := strings.Index(makefile, "\n"+name+"=")
	if idx == -1 {
		return ""
	}
	line := makefile[idx+1+len(name)+1:]
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	return strings.TrimSpace(line)
}

// xnetReplaceVersions returns the version of every
// `golang.org/x/net=golang.org/x/net@<version>` replace in a build file.
func xnetReplaceVersions(text string) []string {
	const marker = "golang.org/x/net=golang.org/x/net@"
	var out []string
	for {
		idx := strings.Index(text, marker)
		if idx == -1 {
			return out
		}
		text = text[idx+len(marker):]
		end := strings.IndexAny(text, " \t\n\\\"'")
		if end == -1 {
			end = len(text)
		}
		out = append(out, text[:end])
	}
}

// extractWithModules pulls every "--with <module-path>" argument out of a
// shell snippet, in the order they appear, tolerating the line-continuation
// backslashes Makefile recipes use.
func extractWithModules(recipe string) []string {
	flat := strings.ReplaceAll(recipe, "\\\n", " ")
	fields := strings.Fields(flat)
	var out []string
	for i, f := range fields {
		if f == "--with" && i+1 < len(fields) {
			out = append(out, fields[i+1])
		}
	}
	return out
}

// repoRootForCaddyMakefileTest walks up from the working directory to find
// the repo root (the directory containing go.mod) — this test package's
// working directory is internal/app when `go test` runs it.
func repoRootForCaddyMakefileTest() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", os.ErrNotExist
		}
		dir = parent
	}
}
