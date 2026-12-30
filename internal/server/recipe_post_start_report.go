package server

// What a failed post_start tells its caller (#4766): the step that failed and
// the end of its stderr. post_start handles passwords, keys and tokens (as
// parameters and in the environment), so stderr is scrubbed before any of it
// leaves this file, and none of it is ever logged.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/runhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	// recipePostStartStepPath is the box file the post_start script writes the
	// number of the step it is running to.
	recipePostStartStepPath = "/run/containarium-post-start-step"

	// postStartStepProbe answers with that number as its exit status. It is
	// not read from output, which can arrive after the exec returns (#4529).
	postStartStepProbe = `n=$(cat ` + recipePostStartStepPath + ` 2>/dev/null) || n=0; exit "${n:-0}"`

	maxPostStartTailBytes  = 1024
	maxPostStartTailLines  = 10
	maxPostStartScanBytes  = 64 << 10
	maxPostStartLabelBytes = 80

	postStartRedacted = "[REDACTED]"
)

// postStartStepMarker is the script line recording that step n starts now.
func postStartStepMarker(n int) string {
	return fmt.Sprintf("{ echo %d > %s; } 2>/dev/null || true\n", n, recipePostStartStepPath)
}

// postStartError is a failed post_start. Error is the cause alone, safe to
// log; stderr is raw and leaves only through postStartStderrTail.
type postStartError struct {
	cause  error
	stderr string // set only when the script exited and its output was whole
}

func (e *postStartError) Error() string { return e.cause.Error() }
func (e *postStartError) Unwrap() error { return e.cause }

// describePostStartFailure returns the failed step and cause, which is safe to
// log, and the scrubbed end of its stderr ("" when there is none), which is
// only for the caller of DeployRecipe: it is never logged, nor put in an error
// a skill or crew run may store.
func describePostStartFailure(boxes recipeBoxes, containerName string, recipe *pb.Recipe, params map[string]string, err error) (summary, tail string) {
	summary = err.Error()
	if where := failedPostStartStep(boxes, containerName, recipe); where != "" {
		summary = where + ": " + summary
	}
	var failed *postStartError
	if errors.As(err, &failed) {
		if t := postStartStderrTail(failed.stderr, secretParamValues(recipe, params)); t != "" {
			tail = "\nlast stderr lines:\n" + t
		}
	}
	return summary, tail
}

// failedPostStartStep names the step post_start was in, from the recipe's own
// text (no parameter is expanded in it). "" when that cannot be told.
func failedPostStartStep(boxes recipeBoxes, containerName string, recipe *pb.Recipe) string {
	_, _, n, err := boxes.ExecWithExitCode(containerName, []string{"sh", "-c", postStartStepProbe})
	if err != nil {
		log.Printf("[recipe] could not read the failed post_start step on %q: %v", containerName, err)
		return ""
	}
	steps := recipe.GetPostStart()
	if n < 1 || n > len(steps) {
		return ""
	}
	label := ""
	for _, line := range strings.Split(steps[n-1], "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			label = line
			break
		}
	}
	if len(label) > maxPostStartLabelBytes {
		cut := maxPostStartLabelBytes
		for !utf8.RuneStart(label[cut]) {
			cut--
		}
		label = label[:cut] + "…"
	}
	return fmt.Sprintf("step %d of %d (%s)", n, len(steps), label)
}

var secretParamName = regexp.MustCompile(`(?i)pass|secret|token|key|credential`)

// secretParamValues are the parameter values that must not be echoed back.
func secretParamValues(recipe *pb.Recipe, params map[string]string) []string {
	var out []string
	for _, p := range recipe.GetParameters() {
		v := params[p.GetName()]
		if v != "" && (p.GetType() == "password" || secretParamName.MatchString(p.GetName())) {
			out = append(out, v)
		}
	}
	return out
}

// secretForm is one way of printing a secret. foldCase is set for the
// percent-encoded forms, whose hex digits tools print in either case.
type secretForm struct {
	text     string
	foldCase bool
}

// secretForms are the ways a tool may print secret: as is, line by line,
// shell-quoted, URL-encoded, JSON-escaped or base64.
func secretForms(secret string) []secretForm {
	texts := []string{
		secret,
		// Inside single quotes, as buildPostStartScript exports it and
		// `set -x` prints it.
		strings.Trim(shellSingleQuote(secret), "'"),
		strings.ReplaceAll(secret, "'", `'\''`),
		base64.StdEncoding.EncodeToString([]byte(secret)),
		base64.RawStdEncoding.EncodeToString([]byte(secret)),
	}
	// Go escapes &, < and > in JSON by default; jq, Python and Node do not.
	for _, escapeHTML := range []bool{true, false} {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(escapeHTML)
		if err := enc.Encode(secret); err == nil {
			texts = append(texts, strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(b.String(), "\n"), `"`), `"`))
		}
	}
	if strings.Contains(secret, "\n") {
		for _, line := range strings.Split(secret, "\n") {
			if line = strings.TrimSpace(line); len(line) >= 4 {
				texts = append(texts, line)
			}
		}
	}
	forms := make([]secretForm, 0, len(texts)+2)
	for _, t := range texts {
		forms = append(forms, secretForm{text: t})
	}
	for _, t := range []string{url.QueryEscape(secret), url.PathEscape(secret)} {
		forms = append(forms, secretForm{text: t, foldCase: t != secret})
	}
	return forms
}

// plainText is s without terminal escape sequences or control characters
// other than newline and tab: the tail ends up on the caller's terminal.
func plainText(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\r", "\n"), "?")
	s = ansiEscape.ReplaceAllString(s, "")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
}

var (
	ansiEscape      = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]")
	privateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\z)`)
	opaqueCandidate = regexp.MustCompile(`[A-Za-z0-9+/=_.-]{20,}`)
)

// looksOpaque reports whether s reads as a generated secret rather than a
// word, path or package name: the box makes secrets the daemon never sees.
func looksOpaque(s string) bool {
	var upper, lower, digit bool
	run, longest := 0, 0
	for _, r := range s {
		upper = upper || unicode.IsUpper(r)
		lower = lower || unicode.IsLower(r)
		digit = digit || unicode.IsDigit(r)
		if strings.ContainsRune("+/=_.-", r) {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	letter := upper || lower
	return (upper && lower && digit) || (longest >= 16 && (letter && digit || upper && lower))
}

// postStartStderrTail is the last lines of stderr with secrets removed, at
// most maxPostStartTailLines lines and maxPostStartTailBytes bytes. Scrubbing
// runs before the cut so a secret across it leaves no part behind.
func postStartStderrTail(stderr string, secrets []string) string {
	if len(stderr) > maxPostStartScanBytes {
		stderr = stderr[len(stderr)-maxPostStartScanBytes:]
		// The first line may start inside a secret.
		_, stderr, _ = strings.Cut(stderr, "\n")
	}
	// An unterminated last line may still be arriving (#4529), and half a
	// secret matches nothing.
	stderr = stderr[:strings.LastIndexByte(stderr, '\n')+1]
	s := plainText(stderr)

	var forms []secretForm
	for _, secret := range secrets {
		forms = append(forms, secretForms(secret)...)
	}
	// Longest first, so a short form never splits a longer one.
	slices.SortFunc(forms, func(a, b secretForm) int { return len(b.text) - len(a.text) })
	for _, f := range forms {
		// The same cleaning as s, or a secret with such a character in it
		// would no longer match.
		text := plainText(f.text)
		switch {
		case text == "":
		case f.foldCase:
			s = regexp.MustCompile("(?i)"+regexp.QuoteMeta(text)).ReplaceAllLiteralString(s, postStartRedacted)
		default:
			s = strings.ReplaceAll(s, text, postStartRedacted)
		}
	}
	s = privateKeyBlock.ReplaceAllString(s, postStartRedacted)
	s = audit.Redact(s)
	for _, p := range inBoxSecretPatterns {
		s = p.pattern.ReplaceAllString(s, p.replace)
	}
	// NewRedactor only fails on extra patterns, and none are given.
	if r, err := runhook.NewRedactor(nil); err == nil {
		s = r.Text(s)
	} else {
		return ""
	}
	s = opaqueCandidate.ReplaceAllStringFunc(s, func(m string) string {
		if looksOpaque(m) {
			return postStartRedacted
		}
		return m
	})

	lines := strings.Split(strings.TrimSpace(s), "\n")
	s = strings.Join(lines[max(0, len(lines)-maxPostStartTailLines):], "\n")
	if len(s) > maxPostStartTailBytes {
		cut := len(s) - maxPostStartTailBytes
		for cut < len(s) && !utf8.RuneStart(s[cut]) {
			cut++
		}
		s = s[cut:]
	}
	return s
}
