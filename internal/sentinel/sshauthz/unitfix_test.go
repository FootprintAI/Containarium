package sshauthz

import (
	"strings"
	"testing"
)

const staleUnit = `[Service]
ExecStart=/usr/local/bin/sshpiperd \
  -i /etc/sshpiper/host_key \
  -p 22 \
  --drop-hostkeys-message \
  /usr/local/bin/containariumd sentinel ssh-authz-plugin
Restart=always
`

func TestEnsureLoginGraceInUnit(t *testing.T) {
	tests := []struct {
		name        string
		unit        string
		wantChanged bool
		wantErr     bool
		wantHas     string
		wantCount   int
	}{
		{name: "absent flag is added", unit: staleUnit, wantChanged: true, wantHas: "--login-grace-time 90s", wantCount: 1},
		{name: "already 90s is untouched", unit: strings.Replace(staleUnit, "-p 22 \\", "-p 22 \\\n  --login-grace-time 90s \\", 1), wantCount: 1},
		{name: "equals form at the minimum is untouched", unit: strings.Replace(staleUnit, "-p 22 \\", "-p 22 \\\n  --login-grace-time=70s \\", 1), wantCount: 1},
		{name: "30s is raised", unit: strings.Replace(staleUnit, "-p 22 \\", "-p 22 \\\n  --login-grace-time 30s \\", 1), wantChanged: true, wantHas: "--login-grace-time 90s", wantCount: 1},
		{name: "single-line ExecStart", unit: "[Service]\nExecStart=/usr/local/bin/sshpiperd -p 22 plugin\n", wantChanged: true, wantHas: "sshpiperd --login-grace-time 90s -p 22", wantCount: 1},
		{name: "no sshpiperd ExecStart is an error", unit: "[Service]\nExecStart=/bin/true\n", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := EnsureLoginGraceInUnit(tc.unit)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if changed != tc.wantChanged {
				t.Fatalf("changed = %v, want %v\n%s", changed, tc.wantChanged, got)
			}
			if !tc.wantChanged && got != tc.unit {
				t.Fatalf("unchanged unit was rewritten:\n%s", got)
			}
			if tc.wantHas != "" && !strings.Contains(got, tc.wantHas) {
				t.Fatalf("missing %q in\n%s", tc.wantHas, got)
			}
			if n := strings.Count(got, "login-grace-time"); n != tc.wantCount {
				t.Fatalf("login-grace-time appears %d times, want %d\n%s", n, tc.wantCount, got)
			}
			// Idempotent: a second pass changes nothing.
			again, changed2, err := EnsureLoginGraceInUnit(got)
			if err != nil || changed2 || again != got {
				t.Fatalf("not idempotent: changed=%v err=%v", changed2, err)
			}
		})
	}
}
