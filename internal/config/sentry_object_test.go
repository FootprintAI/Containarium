package config

import (
	"strings"
	"testing"
)

func TestSentryObjectGap(t *testing.T) {
	tests := []struct {
		name  string
		armed bool
		obj   string
		want  bool
	}{
		{"armed, no object", true, "", true},
		{"armed, blank object", true, "  \t", true},
		{"armed, embedded", true, "embedded", false},
		{"armed, path", true, "/opt/netpolicy.bpf.o", false},
		{"not armed, no object", false, "", false},
		{"not armed, object", false, "embedded", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SentryObjectGap(tt.armed, tt.obj)
			if (got != "") != tt.want {
				t.Fatalf("SentryObjectGap(%v, %q) = %q, want gap=%v", tt.armed, tt.obj, got, tt.want)
			}
			if tt.want {
				for _, s := range []string{EnvThreatSentry, EnvNetworkPolicyBPFObject, "embedded"} {
					if !strings.Contains(got, s) {
						t.Errorf("message %q does not name %q", got, s)
					}
				}
			}
		})
	}
}
