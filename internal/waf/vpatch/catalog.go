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
	// KnownGaps names forms of this CVE's exploit that the rules are known to
	// let through, beyond the gaps every patch shares; printed with the patch.
	KnownGaps string
	// Rules is the SecLang, deny actions included. Ids are in the reserved
	// range.
	Rules string
}

// catalog is reviewed in this repository; every entry has exploit and benign
// requests in catalog_test.go.
var catalog = map[string]Entry{
	"CVE-2014-6271": {
		CVE:     "CVE-2014-6271",
		Summary: "Shellshock: a Bash function definition, with a command after it, in a value a CGI server puts in the environment",
		AlsoRefuses: "any request header, cookie or parameter value, and any body value at a line start or after a quote, =, & or >, " +
			"that begins with () {, even an anonymous function with nothing after it",
		KnownGaps: "a value that reaches Bash's environment encoded in a way the rules do not decode (base64, or a body format " +
			"other than a form, multipart, JSON, XML or plain lines, such as a YAML scalar after a key); a function definition " +
			"that does not start the value the rules see",
		// Bash before the fix imports an environment value that starts with
		// "() {" as a function definition and runs whatever follows it. A CGI
		// server (Apache mod_cgi, and others) puts every request header in the
		// environment as HTTP_*, and the query string as QUERY_STRING; scripts
		// copy parameters, cookies and body values there too. The anchor is the
		// start of a value, as Bash sees it, with blanks allowed around the
		// parentheses so the later forms (CVE-2014-6278, -7169) match too; CRS
		// 932170/932171 anchor the same way. URL decoding twice catches double
		// encoding.
		Rules: `SecRule REQUEST_HEADERS|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS|ARGS_NAMES|QUERY_STRING "@rx ^\s*\(\s*\)\s*\{" "id:41002,phase:2,deny,status:403,log,t:none,t:urlDecodeUni,t:urlDecodeUni,msg:'virtual patch CVE-2014-6271 (Shellshock)',tag:'containarium-virtual-patch'"` + "\n" +
			// The body as text: a value starts at a line, after a quote (JSON,
			// XML attributes), after = or & (a form the parser did not read),
			// or after > (XML text). Decoded as the Log4Shell rule decodes it.
			`SecRule REQUEST_BODY "@rx (?:^|[\r\n\"'=&>])\s*\(\s*\)\s*\{" "id:41003,phase:2,deny,status:403,log,t:none,t:removeNulls,t:urlDecodeUni,t:jsDecode,t:htmlEntityDecode,msg:'virtual patch CVE-2014-6271 (Shellshock)',tag:'containarium-virtual-patch'"`,
	},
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
	"CVE-2022-22965": {
		CVE:     "CVE-2022-22965",
		Summary: "Spring4Shell: a request parameter that binds through the class property to the class loader",
		AlsoRefuses: "any query, form or multipart parameter name whose path has a class segment followed by another property, " +
			"such as class.name or user.class.x, also with the binder's _ or ! field prefix",
		KnownGaps: "a form body in a charset that is not ASCII-compatible, such as EBCDIC; a multipart field name sent as an " +
			"RFC 2047 encoded word other than a plain Q-encoded one (=?UTF-8?B?...?=); binding paths other than the class " +
			"property, which the advisory says may exist",
		// Spring's data binder (MVC and WebFlux) sets a bean property for each
		// request parameter, by name: the query, a URL-encoded form and
		// multipart fields. On JDK 9+ the path class.module.classLoader reaches
		// Tomcat's access log valve and writes a JSP. A "class" segment can
		// only resolve to getClass(), so any path through it is refused, as
		// Spring's own workaround (disallowedFields class.*, *.class.*) does,
		// case insensitively, and with the binder's field prefixes _ and !.
		// The engine URL-decodes names once, as the server does.
		Rules: `SecRule ARGS_NAMES "@rx (?i)(?:^[_!]?|\.)class\." "id:41004,phase:2,deny,status:403,log,t:none,t:removeNulls,msg:'virtual patch CVE-2022-22965 (Spring4Shell)',tag:'containarium-virtual-patch'"` + "\n" +
			// Multipart fields are read from the raw body (rule 41000): the name
			// parameter of a part's Content-Disposition, quoted or not, also as
			// RFC 2231 name*= and as a Q-encoded word.
			`SecRule REQUEST_BODY "@rx (?i)content-disposition\s*:[^\r\n]*?\bname\*?\s*=\s*(?:[a-z0-9_-]*'[a-z0-9_-]*')?\"?\s*(?:[_!]|[^\"\r\n;]*[.?])?class\." "id:41005,phase:2,deny,status:403,log,t:none,t:removeNulls,t:urlDecodeUni,msg:'virtual patch CVE-2022-22965 (Spring4Shell)',tag:'containarium-virtual-patch'"`,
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
