// Package vpatch is the catalog of virtual patches (#4105): reviewed SecLang
// rules, keyed by CVE id, that the ingress proxy runs in a handler of their own
// ahead of a route's tenant WAF. Nothing here is built from finding text: a CVE
// with no entry has no virtual patch. Pure, no I/O.
//
// Design: docs/architecture/virtual-patch-from-finding.md.
package vpatch

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Marker is the first line of every patch handler's directives. It is how the
// route sync tells a live patch handler from a tenant WAF handler.
const Marker = "# containarium virtual patch"

// FirstRuleID and LastRuleID bound the rule ids reserved for the catalog. They
// sit in the range ModSecurity leaves for local rules, clear of the ids the
// tenant WAF adds (100001-100010, 200002) and of the CRS (900000-999999).
const (
	FirstRuleID = 41000
	LastRuleID  = 41999
)

// rawBodyRuleID is the handler's own rule, which only picks the body parser.
const rawBodyRuleID = FirstRuleID

// maxInspectedBody is how much of a request body a patch inspects, the same
// limit as the tenant WAF on the ingress.
const maxInspectedBody = 128 * 1024

// ErrNoPatch is returned for a CVE with no catalog entry.
var ErrNoPatch = errors.New("no virtual patch available")

// Entry is one CVE's patch.
type Entry struct {
	CVE     string
	Summary string
	// AlsoRefuses names requests that are not exploits but that the rules
	// refuse on purpose; printed with the patch. Each has a case in
	// catalog_test.go.
	AlsoRefuses string
	// Rules is the SecLang, deny actions included. Ids are in the reserved
	// range.
	Rules string
}

// catalog is reviewed in this repository; every entry has exploit and benign
// requests in catalog_test.go.
var catalog = map[string]Entry{
	"CVE-2021-44228": {
		CVE:         "CVE-2021-44228",
		Summary:     "Log4Shell: a JNDI lookup in any request field",
		AlsoRefuses: "any lookup nested in another, such as ${a${b}} or ${PATH:-${HOME}/bin}, in any request field",
		// A lookup that opens with jndi, or a lookup nested in another, which is
		// how the obfuscated forms (${${lower:j}ndi:...}, ${${::-j}...) spell it.
		// A nested lookup is refused even when it is not an exploit
		// (${PATH:-${HOME}/bin}), as CRS 944150 does; the scope text says so.
		// Decoded the way the application would before Log4j sees the string:
		// NUL bytes removed first (a UTF-16 or UTF-32 body, which JSON and
		// XML parsers decode on their own), then URL decoding twice (double
		// encoding), then JSON/JavaScript escapes (\u0024 for a dollar
		// sign), then HTML/XML character references (&#36;), in that order so
		// an escaped reference (\u0026#36;) is decoded too.
		Rules: `SecRule REQUEST_LINE|ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|REQUEST_HEADERS_NAMES|REQUEST_BODY "@rx \$\{[^}]{0,15}(?:\$\{|jndi\s*:)" "id:41001,phase:2,deny,status:403,log,t:none,t:removeNulls,t:urlDecodeUni,t:urlDecodeUni,t:jsDecode,t:htmlEntityDecode,t:lowercase,msg:'virtual patch CVE-2021-44228 (Log4Shell)',tag:'containarium-virtual-patch'"`,
	},
}

// normalize is the catalog key for a CVE id as a finding or a person writes it.
func normalize(cve string) string { return strings.ToUpper(strings.TrimSpace(cve)) }

// CVEs lists the catalog, sorted.
func CVEs() []string {
	out := make([]string, 0, len(catalog))
	for cve := range catalog {
		out = append(out, cve)
	}
	slices.Sort(out)
	return out
}

// Lookup returns the patch for cve, or ErrNoPatch.
func Lookup(cve string) (Entry, error) {
	e, ok := catalog[normalize(cve)]
	if !ok {
		return Entry{}, fmt.Errorf("%w for %q", ErrNoPatch, cve)
	}
	return e, nil
}

// Directives is the whole configuration of a patch handler holding the rules of
// cves: no CRS, only the patches. block decides between refusing and only
// recording a match (the host's enforce switch). The same set of CVEs, in any
// order, gives the same text.
func Directives(block bool, cves ...string) (string, error) {
	if len(cves) == 0 {
		return "", fmt.Errorf("%w: no CVE given", ErrNoPatch)
	}
	keys := make([]string, 0, len(cves))
	for _, cve := range cves {
		if _, err := Lookup(cve); err != nil {
			return "", err
		}
		keys = append(keys, normalize(cve))
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)

	engine := "DetectionOnly"
	if block {
		engine = "On"
	}
	limit := strconv.Itoa(maxInspectedBody)
	var b strings.Builder
	b.WriteString(Marker + "\n" +
		"SecRuleEngine " + engine + "\n" +
		"SecRequestBodyAccess On\n" +
		"SecResponseBodyAccess Off\n" +
		"SecRequestBodyInMemoryLimit " + limit + "\n" +
		// Inspect what fits and pass the rest, as the tenant WAF does when it
		// is not failing closed: a patch must not refuse large uploads.
		"SecRequestBodyLimit " + limit + "\n" +
		"SecRequestBodyLimitAction ProcessPartial\n" +
		// Every body that is not a URL-encoded form is inspected whole as
		// text: JSON, XML and plain text are otherwise not parsed at all, and
		// the multipart parser leaves file names and file contents out of
		// ARGS. RAW puts the body in REQUEST_BODY, where the catalog rules
		// decode it themselves.
		`SecRule REQBODY_PROCESSOR "!@streq URLENCODED" "id:` + strconv.Itoa(rawBodyRuleID) + `,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=RAW"`)
	for _, k := range keys {
		b.WriteString("\n" + catalog[k].Rules)
	}
	return b.String(), nil
}

// IsPatch reports whether directives are a patch handler's.
func IsPatch(directives string) bool { return strings.HasPrefix(directives, Marker+"\n") }
