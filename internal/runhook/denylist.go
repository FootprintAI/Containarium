package runhook

import (
	"fmt"
	"path"
	"strings"
)

// Caller deny entries (AgentCommandPolicy.deny, #3902). The element grammar is the
// allowlist's: whitespace-separated elements, the first the executable name, every
// other a pattern where `*` matches any run of characters inside ONE element. The
// match is by PREFIX: a command is refused when its leading elements match an entry,
// whatever follows, in every segment of a compound line and in quoted shell
// commands nested as deep as the hard-deny scan reads. Wrappers such as env, nice,
// timeout or xargs are not recognised, as for the allowlist; a quoted word that is
// itself a command line is read, so `echo "python3 x"` matches an entry for python3
// (fail closed, like the hard denies).

// MaxDenyEntries and MaxDenyEntryBytes bound a deny list; they are the allowlist's limits.
const (
	MaxDenyEntries    = MaxAllowEntries
	MaxDenyEntryBytes = MaxAllowEntryBytes
)

// Denylist is a parsed set of deny entries.
type Denylist struct {
	entries [][]string
}

// ParseDenylist parses entries. Each must be a non-empty simple command (no operator,
// quote, expansion or leading assignment). Unlike an allowlist entry, one may name an
// interpreter with a code flag: that is exactly what an owner wants to deny.
func ParseDenylist(entries []string) (Denylist, error) {
	if len(entries) > MaxDenyEntries {
		return Denylist{}, fmt.Errorf("deny list has %d entries, at most %d are allowed", len(entries), MaxDenyEntries)
	}
	var d Denylist
	for _, e := range entries {
		if len(e) > MaxDenyEntryBytes {
			return Denylist{}, fmt.Errorf("deny entry is over %d bytes", MaxDenyEntryBytes)
		}
		if strings.TrimSpace(e) == "" {
			return Denylist{}, fmt.Errorf("deny entry is empty")
		}
		if strings.ContainsAny(e, ";&|<>()`$\n\\'\"") {
			return Denylist{}, fmt.Errorf("deny entry %q holds a shell operator, quote or expansion", e)
		}
		words := strings.Fields(e)
		if isAssignment(words[0]) {
			return Denylist{}, fmt.Errorf("deny entry %q starts with an assignment", e)
		}
		d.entries = append(d.entries, words)
	}
	return d, nil
}

// Match reports whether any segment of c, or of a shell command quoted inside it, starts with an entry.
func (d Denylist) Match(c Command) bool {
	if len(d.entries) == 0 {
		return false
	}
	return d.matchCommand(c, 0)
}

func (d Denylist) matchCommand(c Command, depth int) bool {
	for _, w := range c.AssignWords {
		if eq := strings.IndexByte(w, '='); eq >= 0 && d.matchWord(w[eq+1:], depth) {
			return true
		}
	}
	for _, seg := range c.Segments {
		if d.matchSegment(seg) {
			return true
		}
		for _, w := range seg {
			if d.matchWord(w, depth) {
				return true
			}
		}
	}
	return false
}

// matchWord reads a word that is itself a command line (a quoted `sh -c` argument) one level deeper.
func (d Denylist) matchWord(w string, depth int) bool {
	if depth >= maxNestedShell || !hasShellMeta(w) {
		return false
	}
	inner, err := ParseCommand(w)
	return err == nil && d.matchCommand(inner, depth+1)
}

func (d Denylist) matchSegment(words []string) bool {
	if len(words) == 0 {
		return false
	}
	for _, e := range d.entries {
		if len(words) < len(e) || (words[0] != e[0] && path.Base(words[0]) != e[0]) {
			continue
		}
		ok := true
		for i := 1; i < len(e) && ok; i++ {
			ok = globMatch(e[i], words[i])
		}
		if ok {
			return true
		}
	}
	return false
}
