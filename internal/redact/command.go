package redact

import "regexp"

const masked = "[REDACTED]"

var (
	// secretFlag matches a flag whose value is the next argument.
	secretFlag = regexp.MustCompile(`(?i)^--?[a-z-]*(password|passwd|token|secret|api[_-]?key|access[_-]?key)$`)
	// argPatterns are shapes a command line carries that audit.Redact, written
	// for log lines, does not cover.
	argPatterns = []struct {
		pattern *regexp.Regexp
		replace string
	}{
		{regexp.MustCompile(`(?i)\b(authorization\s*:\s*)(?:(?:bearer|basic|token)\s+)?\S+`), "${1}" + masked},
		{regexp.MustCompile(`(?i)(--?[a-z-]*(?:password|token|secret|key)=)(?:"[^"]*"|'[^']*'|\S+)`), "${1}" + masked},
		// The same flags written inside one string, as in sh -c.
		{regexp.MustCompile(`(?i)(--?[a-z-]*(?:password|passwd|token|secret|api[_-]?key|access[_-]?key)\s+)("[^"]*"|'[^']*'|\S+)`), "${1}" + masked},
		{regexp.MustCompile(`(?i)\b(token=)(?:"[^"]*"|'[^']*'|\S+)`), "${1}" + masked},
		{regexp.MustCompile(`(?i)(x-api-key\s*:\s*)\S+`), "${1}" + masked},
		{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`), "${1}" + masked + "@"},
		{regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})`), masked},
	}
)

// secretAssignment matches an argument that is one whole `name=value`, whose
// value may hold spaces.
var secretAssignment = regexp.MustCompile(`(?is)^((?:--?)?(?:[a-z0-9]+[_-])*[a-z-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)=).+$`)

// Command masks text that is, or names part of, a command line.
func Command(s string) string {
	s = Redact(s)
	for _, p := range argPatterns {
		s = p.pattern.ReplaceAllString(s, p.replace)
	}
	return s
}

// Argv masks each argument, and the value that follows a secret flag.
// It does not modify argv.
func Argv(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	out := make([]string, len(argv))
	for i, a := range argv {
		if i > 0 && secretFlag.MatchString(argv[i-1]) {
			out[i] = masked
			continue
		}
		if m := secretAssignment.FindStringSubmatch(a); m != nil {
			out[i] = m[1] + masked
			continue
		}
		out[i] = Command(a)
	}
	return out
}
