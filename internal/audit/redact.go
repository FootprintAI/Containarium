package audit

import (
	"strings"

	"github.com/footprintai/containarium/internal/redact"
)

// Phase 4.4 — audit-log redaction policy (audit C-MED-5).
//
// The audit_logs.detail column is a free-text TEXT field. Today
// the HTTP audit middleware writes only `duration=...` there, but
// nothing prevents a future handler from logging a request body
// containing a secret, a token, a password, etc. — and once a
// secret lands in audit_logs it's hard to scrub (the table is
// often replicated off-host for compliance retention).
//
// The defense is layered:
//   1. NEVER write request bodies or response bodies to audit
//      detail. The middleware enforces this — see middleware.go.
//   2. NEVER write query strings; the middleware records only
//      r.URL.Path. (?token= and similar are already deprecated
//      by Phase 1.5, but the middleware is the belt-and-braces
//      check.)
//   3. Whatever else does end up in `detail`, run it through
//      Redact before storage so common sensitive patterns are
//      scrubbed.
//
// The redaction is deliberately conservative — false-positives
// (over-redaction) are fine in an audit trail; false-negatives
// (a leaked secret) aren't.

// Redact scrubs common sensitive patterns from `s` (see internal/redact).
func Redact(s string) string { return redact.Redact(s) }

// HasSensitive returns true if `s` looks like it contains a pattern Redact
// would scrub.
func HasSensitive(s string) bool { return redact.HasSensitive(s) }

// TrimDetail enforces the upper-bound on audit detail length so
// a buggy handler that logs a 10MB request body can't bloat the
// audit table. The cap is generous (8 KiB) — anything realistic
// fits.
const MaxDetailLength = 8 * 1024

// SanitizeDetail combines Redact with a length cap; this is the
// canonical entry point for anything writing to audit_logs.detail.
func SanitizeDetail(s string) string {
	s = Redact(s)
	if len(s) > MaxDetailLength {
		s = s[:MaxDetailLength] + " [truncated]"
	}
	return strings.TrimSpace(s)
}
