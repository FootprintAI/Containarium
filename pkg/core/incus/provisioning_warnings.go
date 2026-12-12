package incus

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// ProvisioningWarningsKey is the Incus config key keeping the provisioning
// steps that failed without failing the box's create (a stack's pre- or
// post-install step, #4171), so an async creator, who holds only the CREATING
// answer, can read them from GetContainer once the box settles (#4200). The
// value is a JSON list of strings, bounded by BoundProvisioningWarnings.
// Written by the create once the steps have run, only when there is at least
// one warning; a new create is a new instance and starts without it. Absent =
// no warnings, or a box created before the key existed.
const ProvisioningWarningsKey = "user.containarium.provisioning_warnings"

// The bounds on what a box keeps: at most MaxProvisioningWarnings entries of
// at most MaxProvisioningWarningBytes bytes each. A stack step's warning is
// its name plus a 600-byte output tail, so one fits whole.
const (
	MaxProvisioningWarnings     = 8
	MaxProvisioningWarningBytes = 1024
)

const cutMarker = "..."

// BoundProvisioningWarnings returns warnings cut to the bounds: an entry over
// MaxProvisioningWarningBytes is cut on a rune boundary and ends in "...";
// past MaxProvisioningWarnings entries the last one kept says how many more
// were left out (the daemon log has every line). Nil for none.
func BoundProvisioningWarnings(warnings []string) []string {
	if len(warnings) == 0 {
		return nil
	}
	n := len(warnings)
	if n > MaxProvisioningWarnings {
		n = MaxProvisioningWarnings - 1
	}
	out := make([]string, 0, MaxProvisioningWarnings)
	for _, w := range warnings[:n] {
		out = append(out, cutWarning(w))
	}
	if left := len(warnings) - n; left > 0 {
		out = append(out, fmt.Sprintf("%d more provisioning warning(s) not kept; see the daemon log", left))
	}
	return out
}

// cutWarning makes w valid UTF-8 (a proto3 string must be) and cuts it to
// MaxProvisioningWarningBytes.
func cutWarning(w string) string {
	w = strings.ToValidUTF8(w, "")
	if len(w) <= MaxProvisioningWarningBytes {
		return w
	}
	end := MaxProvisioningWarningBytes - len(cutMarker)
	for end > 0 && !utf8.RuneStart(w[end]) {
		end--
	}
	return w[:end] + cutMarker
}

// EncodeProvisioningWarnings returns the ProvisioningWarningsKey value for
// warnings, bounded; empty when there are none.
func EncodeProvisioningWarnings(warnings []string) string {
	bounded := BoundProvisioningWarnings(warnings)
	if len(bounded) == 0 {
		return ""
	}
	raw, err := json.Marshal(bounded)
	if err != nil {
		// A []string always marshals; keep the signature honest anyway.
		return ""
	}
	return string(raw)
}

// provisioningWarningsFromConfig reads ProvisioningWarningsKey. Absent,
// empty or unparseable reads as none, so a hand-edited key never breaks a
// list; what parses is bounded again, as the writer would have.
func provisioningWarningsFromConfig(cfg map[string]string) []string {
	raw := cfg[ProvisioningWarningsKey]
	if raw == "" {
		return nil
	}
	var warnings []string
	if err := json.Unmarshal([]byte(raw), &warnings); err != nil {
		return nil
	}
	return BoundProvisioningWarnings(warnings)
}
