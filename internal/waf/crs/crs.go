// Package crs is the OWASP CRS configuration both WAF data planes load: the
// ingress Caddy handler (internal/app) and the in-host proxy (internal/waf).
// It only builds SecLang text and imports no WAF engine.
package crs

import (
	"strconv"
	"strings"
)

// allowedMethods is the CRS allowed-methods value the WAF sets (crs-setup.conf
// rule 900200). The CRS default rejects PUT, PATCH and DELETE, which would break
// ordinary REST apps as soon as blocking is on. No rule is removed, and rule
// 911100 still rejects any other method. Request content types stay at the CRS
// default: neither plane puts gRPC through the rules, so listing gRPC types would
// only admit bodies the rules cannot read.
const allowedMethods = "GET HEAD POST OPTIONS PUT PATCH DELETE"

// Options selects the variable parts of the configuration. The zero value is
// observe-only at paranoia level 1 with every rule.
type Options struct {
	// Enforce selects SecRuleEngine On (block) over DetectionOnly (record).
	Enforce bool
	// ParanoiaLevel is the CRS paranoia level 1-4; 0 and 1 keep the default.
	ParanoiaLevel uint32
	// ExcludedRuleIDs are removed after the rules are loaded.
	ExcludedRuleIDs []uint32
	// Before holds directives loaded ahead of the rules, for rules that have to
	// run first within a phase.
	Before string
}

// Directives returns the recommended Coraza baseline, the CRS setup and the full
// OWASP CRS, from the rule files embedded by coraza-coreruleset (the @-prefixed
// paths, which coraza-caddy embeds too). The CRS setup values are set before the
// rules are included, because the CRS applies its own default only to what is
// still unset.
func Directives(o Options) string {
	var b strings.Builder
	b.WriteString("Include @coraza.conf-recommended\n" +
		"Include @crs-setup.conf.example\n" +
		"SecAction \"id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=" + allowedMethods + "'\"\n")
	if o.ParanoiaLevel > 1 {
		b.WriteString("SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=" +
			strconv.FormatUint(uint64(o.ParanoiaLevel), 10) + "\"\n")
	}
	b.WriteString(o.Before)
	b.WriteString("Include @owasp_crs/*.conf\n")
	if len(o.ExcludedRuleIDs) > 0 {
		b.WriteString("SecRuleRemoveById")
		for _, id := range o.ExcludedRuleIDs {
			b.WriteString(" " + strconv.FormatUint(uint64(id), 10))
		}
		b.WriteString("\n")
	}
	engine := "DetectionOnly"
	if o.Enforce {
		engine = "On"
	}
	b.WriteString("SecRuleEngine " + engine)
	return b.String()
}
