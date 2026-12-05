package guardrail

import (
	"context"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// PHONE_US must match a phone number, not the last ten digits of a longer
// digit run (a CI run id, a database id). All values are synthetic.
func TestRulesEngine_PhoneUSDigitBoundaries(t *testing.T) {
	tests := []struct {
		name string
		text string
		want string // matched PHONE_US text; "" means no finding
	}{
		{"12-digit id", "run 123456789012 done", ""},
		{"11-digit id", "run 12345678901 done", ""},
		{"11-digit id in URL", "https://ci.example.com/runs/12345678901/job/1", ""},
		{"12-digit id in URL", "https://ci.example.com/runs/123456789012", ""},
		{"11-digit id in log line", "2026-01-02T03:04:05Z level=info id=12345678901 ok", ""},
		{"digits trailing an identifier", "see run_id5551234567 for details", ""},
		{"10-digit suffix of a 13-digit id", "ids 9915551234567", ""},
		{"hyphenated", "call 555-123-4567 now", "555-123-4567"},
		{"parenthesised", "call (555) 123-4567 now", "(555) 123-4567"},
		{"dotted", "call 555.123.4567.", "555.123.4567"},
		{"spaced", "call 555 123 4567 now", "555 123 4567"},
		{"bare", "call 5551234567 now", "5551234567"},
		{"+1 hyphenated", "call +1-555-123-4567 now", "+1-555-123-4567"},
		{"+1 parenthesised", "call +1 (555) 123-4567 now", "+1 (555) 123-4567"},
		{"+1 bare", "call +15551234567 now", "+15551234567"},
		{"at start and end of text", "5551234567", "5551234567"},
		{"after punctuation", "tel:555-123-4567;", "555-123-4567"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := RulesEngine{}.Scan(context.Background(), &pb.GuardrailScanRequest{
				Units: []*pb.GuardrailTextUnit{{UnitId: "u", Text: tc.text}},
				Kinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII},
			})
			if err != nil {
				t.Fatal(err)
			}
			runes := []rune(tc.text)
			got := ""
			for _, f := range resp.Findings {
				if f.Type == "PHONE_US" {
					got = string(runes[f.Start:f.End])
				}
			}
			if got != tc.want {
				t.Errorf("PHONE_US match in %q = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}
