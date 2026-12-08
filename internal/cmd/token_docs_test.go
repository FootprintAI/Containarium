package cmd

// Lint-style tests for the token examples in the MCP setup guides. Those
// guides are where an agent's token gets minted, so each example has to run
// on a default install and hand out a least-privilege token.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

// mcpGuides are the pages that walk a reader through connecting an MCP client.
var mcpGuides = []string{
	"docs/MCP-INTEGRATION.md",
	"docs/MCP-QUICKSTART.md",
	"mcp-registry-submission/README.md",
}

// unrestrictedHeading is how an example opts out of --scopes: it must sit
// under a heading that says so.
const unrestrictedHeading = "unrestricted operator token"

type tokenExample struct {
	line    int
	heading string
	flags   map[string]string
}

// tokenExamples returns every `containarium token generate` command inside a
// fenced code block of a markdown document, with backslash continuations
// joined.
func tokenExamples(doc string) []tokenExample {
	var out []tokenExample
	var heading, cmd string
	var start int
	inFence := false
	for i, raw := range strings.Split(doc, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "```") {
			inFence = !inFence
			continue
		}
		if !inFence {
			if strings.HasPrefix(line, "#") {
				heading = strings.TrimSpace(strings.TrimLeft(line, "#"))
			}
			continue
		}
		if cmd == "" {
			if strings.HasPrefix(line, "#") {
				continue
			}
			start = i + 1
		}
		if strings.HasSuffix(line, `\`) {
			cmd += strings.TrimSuffix(line, `\`) + " "
			continue
		}
		cmd += line
		for _, bin := range []string{"containarium token generate", "containariumd token generate"} {
			if _, args, found := strings.Cut(cmd, bin); found {
				out = append(out, tokenExample{line: start, heading: heading, flags: shellFlags(args)})
			}
		}
		cmd = ""
	}
	return out
}

// shellFlags reads `--name value` and `--name=value` pairs up to the first
// redirection or command separator.
func shellFlags(args string) map[string]string {
	flags := map[string]string{}
	fields := strings.Fields(args)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if strings.ContainsAny(f[:1], ">|&;)#") {
			break
		}
		name, ok := strings.CutPrefix(f, "--")
		if !ok {
			continue
		}
		name, value, hasValue := strings.Cut(name, "=")
		if !hasValue && i+1 < len(fields) && !strings.ContainsAny(fields[i+1][:1], "->|&;)#") {
			i++
			value = fields[i]
		}
		flags[name] = strings.Trim(value, `"';)`)
	}
	return flags
}

func TestMCPGuideTokenExamples(t *testing.T) {
	for _, guide := range mcpGuides {
		t.Run(guide, func(t *testing.T) {
			doc, err := os.ReadFile(filepath.Join("..", "..", guide))
			if err != nil {
				t.Fatal(err)
			}
			examples := tokenExamples(string(doc))
			if len(examples) == 0 {
				t.Fatal("no `containarium token generate` example found; the guide or the extractor changed")
			}
			for _, ex := range examples {
				for name := range ex.flags {
					if tokenGenerateCmd.Flags().Lookup(name) == nil {
						t.Errorf("line %d: `token generate` has no --%s flag", ex.line, name)
					}
				}

				expiry, ok := ex.flags["expiry"]
				if !ok {
					expiry = tokenGenerateCmd.Flags().Lookup("expiry").DefValue
				}
				if _, err := resolveTokenExpiry(expiry, auth.DefaultMaxTokenExpiry); err != nil {
					t.Errorf("line %d: fails on a default install: %v", ex.line, err)
				}

				scopes, scoped := ex.flags["scopes"]
				for _, s := range auth.ParseScopes(scopes) {
					if !slices.Contains(auth.AllScopes, s) {
						t.Errorf("line %d: scope %q is not in auth.AllScopes", ex.line, s)
					}
				}

				if strings.Contains(strings.ToLower(ex.heading), unrestrictedHeading) {
					continue
				}
				if !scoped || auth.ParseScopes(scopes) == nil {
					t.Errorf("line %d: no --scopes (heading %q does not say %q)", ex.line, ex.heading, unrestrictedHeading)
				}
				if ex.flags["secret-file"] == "" {
					t.Errorf("line %d: no --secret-file", ex.line)
				}
			}
		})
	}
}

// staleTokenAdvice matches a one-year lifetime (over the default cap) and a
// signing secret typed literally on the command line. A "$VAR" reference is
// not a literal.
var staleTokenAdvice = regexp.MustCompile(`8760h|--(jwt-)?secret[ =]+["'][^$"']`)

func TestDocsCarryNoStaleTokenAdvice(t *testing.T) {
	root := filepath.Join("..", "..")
	scanned := 0
	for _, top := range []string{"docs", "cmd/mcp-server", "mcp-registry-submission", "README.md"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !slices.Contains([]string{".md", ".json", ".go"}, filepath.Ext(path)) {
				return err
			}
			b, err := os.ReadFile(path) // #nosec G304,G122 -- test walks the checked-out repo
			if err != nil {
				return err
			}
			scanned++
			for i, line := range strings.Split(string(b), "\n") {
				if m := staleTokenAdvice.FindString(line); m != "" {
					t.Errorf("%s:%d: %q", path, i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 4 {
		t.Fatalf("scanned only %d files", scanned)
	}
}
