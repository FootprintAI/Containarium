//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// anchorOffHost describes what the audit anchor is published to, as this
// shell's environment configures it. The daemon reads the same variables
// (CONTAINARIUM_AUDIT_ANCHOR_BUCKET and CONTAINARIUM_AUDIT_ANCHOR_TSA_URL), as
// does `audit verify-anchor`.
type anchorOffHost struct {
	Path      string // the local anchor file
	LocalOnly bool   // the file exists and nothing off this host receives the anchor
}

// anchorOffHostStatus reports whether the audit anchor has a copy that does
// not live on this host. A local anchor file alone does not survive losing the
// disk: whoever can rewrite the audit chain can rewrite that file too, which is
// what an off-host copy (a bucket, or an RFC 3161 timestamp) prevents (#3772).
//
// An absent anchor file means anchoring has not run on this host, so there is
// nothing to warn about.
func anchorOffHostStatus(path, bucket, tsaURL string) anchorOffHost {
	st := anchorOffHost{Path: path}
	if _, err := os.Stat(path); err != nil {
		return st
	}
	st.LocalOnly = strings.TrimSpace(bucket) == "" && strings.TrimSpace(tsaURL) == ""
	return st
}

// printAnchorOffHost renders the advisory. It prints nothing unless the anchor
// is local-only, and like the rest of doctor's advisory sections it never
// changes the exit code.
func printAnchorOffHost(w io.Writer, st anchorOffHost) {
	if !st.LocalOnly {
		return
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Audit anchor (advisory — does not affect the exit code):")
	_, _ = fmt.Fprintf(w, "  ! %s is the only copy of the audit anchor — it lives on this host, so losing the disk loses the proof the audit chain was not rewritten.\n", st.Path)
	_, _ = fmt.Fprintln(w, "    Set CONTAINARIUM_AUDIT_ANCHOR_BUCKET=gs://<bucket>[/<prefix>] (and/or CONTAINARIUM_AUDIT_ANCHOR_TSA_URL) on the daemon to keep a copy off this host.")
	_, _ = fmt.Fprintln(w, "    (Read from this shell's environment; run doctor under the daemon's unit to see its settings.)")
}

// printDoctorAnchorAdvisory resolves the anchor settings the way the daemon
// and `audit verify-anchor` do, then prints the advisory.
func printDoctorAnchorAdvisory(w io.Writer) {
	path := strings.TrimSpace(os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_PATH"))
	if path == "" {
		path = defaultAuditAnchorPath
	}
	printAnchorOffHost(w, anchorOffHostStatus(path,
		os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_BUCKET"),
		os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_TSA_URL")))
}
