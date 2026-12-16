// Package redact scrubs secret shapes from text that is about to be stored.
// It imports only the standard library, so the client-only build can use it.
package redact

import "regexp"

// The patterns are deliberately conservative: over-redaction is fine in an
// audit record, a leaked secret is not.

// sensitivePatterns each have a regex that matches a known
// sensitive shape and a replacement string. The replacement keeps
// enough of the shape to remain useful for incident investigation
// while removing the secret material.
var sensitivePatterns = []struct {
	pattern *regexp.Regexp
	replace string
}{
	// JWT shape: three base64url-segments separated by dots,
	// preceded by an optional "Bearer ".
	{
		pattern: regexp.MustCompile(`(?i)(?:bearer\s+)?eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
		replace: "[REDACTED-JWT]",
	},
	// `password=...`, `DB_PASSWORD=...`, `GITHUB_TOKEN: ...`: a secret word,
	// alone or as a part of a longer name, and its value (quoted or not).
	{
		pattern: regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[_-])*(?:password|passwd|pass|secret(?:[_-]access)?(?:[_-]key)?|api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token|(?:[a-z0-9]+[_-])+token))\s*[=:]\s*(?:"[^"]*"|'[^']*'|\S+)`),
		replace: "$1=[REDACTED]",
	},
	// AWS-style access key id (AKIA + 16 chars).
	{
		pattern: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		replace: "[REDACTED-AWS-AK]",
	},
	// SSH private-key block start. If a multi-line key got
	// flattened into detail, this neutralizes it.
	{
		pattern: regexp.MustCompile(`-----BEGIN [A-Z ]+PRIVATE KEY-----`),
		replace: "[REDACTED-PRIVATE-KEY]",
	},
	// PEM-style "PRIVATE KEY" anywhere — secondary catch for
	// non-standard headers that the previous pattern missed.
	{
		pattern: regexp.MustCompile(`(?i)private\s*key\s*[:=]\s*\S+`),
		replace: "private_key=[REDACTED]",
	},
}

// Redact scrubs common sensitive patterns from `s`. Returns the
// redacted form. Safe on empty input. The function is pure — no
// global state, no logging.
func Redact(s string) string {
	if s == "" {
		return s
	}
	out := s
	for _, p := range sensitivePatterns {
		out = p.pattern.ReplaceAllString(out, p.replace)
	}
	return out
}

// HasSensitive returns true if `s` looks like it contains a
// pattern Redact would scrub. Useful for tests and for asserting
// "the middleware never lets sensitive data flow through" in
// regression suites.
func HasSensitive(s string) bool {
	if s == "" {
		return false
	}
	for _, p := range sensitivePatterns {
		if p.pattern.MatchString(s) {
			return true
		}
	}
	return false
}
