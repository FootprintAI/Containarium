package crs

import (
	"strings"
	"testing"
)

// The paranoia level is a CRS setup value, so it has to be set before the rules
// are included; a removal only works on rules already loaded.
func TestDirectives_ParanoiaBeforeAndExclusionsAfterTheRules(t *testing.T) {
	d := Directives(Options{Enforce: true, ParanoiaLevel: 3, ExcludedRuleIDs: []uint32{920350, 942100}})
	rules := strings.Index(d, "Include @owasp_crs/")
	level := strings.Index(d, "setvar:tx.blocking_paranoia_level=3")
	removed := strings.Index(d, "SecRuleRemoveById 920350 942100\n")
	if rules < 0 || level < 0 || level > rules || removed < rules {
		t.Fatalf("rules at %d, paranoia at %d, removal at %d:\n%s", rules, level, removed, d)
	}
}

func TestDirectives_Defaults(t *testing.T) {
	for _, level := range []uint32{0, 1} {
		d := Directives(Options{ParanoiaLevel: level})
		for _, absent := range []string{"paranoia_level=", "SecRuleRemoveById"} {
			if strings.Contains(d, absent) {
				t.Errorf("level %d: default directives contain %q", level, absent)
			}
		}
		if !strings.HasSuffix(d, "SecRuleEngine DetectionOnly") {
			t.Errorf("level %d: engine is not DetectionOnly: %s", level, d)
		}
	}
	if d := Directives(Options{Enforce: true}); !strings.HasSuffix(d, "SecRuleEngine On") {
		t.Errorf("enforce: %s", d)
	}
}
