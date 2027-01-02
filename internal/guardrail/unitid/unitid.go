// Package unitid holds the conventions the guardrail hook and an engine
// share on top of the opaque string fields of the engine contract
// (guardrail.proto). They need no wire change; the proto only documents them.
//
//   - A unit id is "<index>" or "<index>:<path>", where path is the file the
//     text came from. The id is split at the first ":" so a path may itself
//     contain one. The hook sends it absolute with symlinks resolved, the
//     form it uses in "ref:<path>" too, so the two can be joined by path.
//   - A unit id "ref:<path>" is a reference unit: the engine returns no
//     findings for it and may use it as context for the other units of the
//     same request.
//   - A unit id "manifest:<name>" is the path-manifest unit: file paths of the
//     designated source units, no contents. It is handled like a reference
//     unit: the engine returns no findings for it and may use it as context,
//     and the hook rejects any finding that names it.
//   - The prefixes "ref:" and "manifest:" are reserved: an id that opens with
//     one is never caller data. A caller whose ids come from data, such as
//     file names, escapes them first (FromFilePath); otherwise an engine
//     would skip that data without reporting a finding or a gap.
//   - A finding of kind SECRET may carry the type "NAME:<label>"; the part
//     before the first ":" is the marker type, the rest a display label.
package unitid

import (
	"fmt"
	"strconv"
	"strings"
)

// referencePrefix opens the id of a reference unit.
const referencePrefix = "ref:"

// manifestPrefix opens the id of the path-manifest unit.
const manifestPrefix = "manifest:"

// Build returns the id of the indexed unit at index. An empty path gives the
// bare "<index>" form.
func Build(index int, path string) string {
	if path == "" {
		return strconv.Itoa(index)
	}
	return strconv.Itoa(index) + ":" + path
}

// Parse splits an indexed unit id into its index and path. The path is "" for
// the bare form and for "<index>:". A reference id, a negative or
// non-numeric index, or an empty id is an error.
func Parse(id string) (index int, path string, err error) {
	head, path, _ := strings.Cut(id, ":")
	index, err = strconv.Atoi(head)
	if err != nil || index < 0 {
		return 0, "", fmt.Errorf("unit id %q is not <index> or <index>:<path>", id)
	}
	return index, path, nil
}

// BuildReference returns the id of the reference unit for path.
func BuildReference(path string) string { return referencePrefix + path }

// ParseReference returns the path of a reference unit id, and false when id
// is not one.
func ParseReference(id string) (path string, ok bool) {
	if rest, found := strings.CutPrefix(id, referencePrefix); found {
		return rest, true
	}
	return "", false
}

// IsReference reports whether id names a reference unit.
func IsReference(id string) bool {
	_, ok := ParseReference(id)
	return ok
}

// SplitType splits a finding type at its first ":" into the marker type and a
// display label. A type with no ":" has an empty label.
func SplitType(t string) (typ, label string) {
	typ, label, _ = strings.Cut(t, ":")
	return typ, label
}

// BuildManifest returns the id of the path-manifest unit called name.
func BuildManifest(name string) string { return manifestPrefix + name }

// ParseManifest returns the name of a manifest unit id, and false when id is
// not one.
func ParseManifest(id string) (name string, ok bool) {
	if rest, found := strings.CutPrefix(id, manifestPrefix); found {
		return rest, true
	}
	return "", false
}

// IsManifest reports whether id names a manifest unit.
func IsManifest(id string) bool {
	_, ok := ParseManifest(id)
	return ok
}

// IsContextOnly reports whether id names a unit that is context for the
// others and never has findings: a reference unit or a manifest unit.
func IsContextOnly(id string) bool { return IsReference(id) || IsManifest(id) }

// FromFilePath returns the unit id for the data file at p, a clean
// slash-separated relative path. It is p itself, except that a path opening
// with a reserved prefix gets "./" in front ("ref:x" becomes "./ref:x"), so
// the file is scanned as data. The id still names the same file when used as
// a path, and no two paths share an id, because a clean path never starts
// with "./".
func FromFilePath(p string) string {
	if IsContextOnly(p) {
		return "./" + p
	}
	return p
}
