package zap

import "testing"

// The installer links /opt/zap/ZAP -> /opt/zap/ZAP_<version> (#3978); the
// version is read from that link because the ZAP API only answers while the
// daemon runs.
func TestVersionFromInstallLink(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   string
	}{
		{"absolute target", "/opt/zap/ZAP_2.15.0", "2.15.0"},
		{"relative target", "ZAP_2.16.1", "2.16.1"},
		{"trailing newline from readlink", "/opt/zap/ZAP_2.15.0\n", "2.15.0"},
		{"empty (no link)", "", ""},
		{"not an install dir", "/opt/zap/other", ""},
		{"prefix without a version", "/opt/zap/ZAP_", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionFromInstallLink(tt.target); got != tt.want {
				t.Errorf("versionFromInstallLink(%q) = %q, want %q", tt.target, got, tt.want)
			}
		})
	}
}

type fakeInstallProbe struct {
	installed bool
	version   string
}

func (f fakeInstallProbe) IsInstalled() bool        { return f.installed }
func (f fakeInstallProbe) InstalledVersion() string { return f.version }

// ZapAvailable and ZapVersion come from the install probe, so a host where ZAP
// is installed but not running still reports its version.
func TestManagerInstallStateFromProbe(t *testing.T) {
	tests := []struct {
		name          string
		probe         fakeInstallProbe
		wantAvailable bool
		wantVersion   string
	}{
		{"not installed", fakeInstallProbe{}, false, ""},
		{"installed, daemon not running", fakeInstallProbe{installed: true, version: "2.15.0"}, true, "2.15.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewManager(nil, nil, ManagerConfig{InstallProbe: tt.probe})
			if got := m.ZapAvailable(); got != tt.wantAvailable {
				t.Errorf("ZapAvailable() = %v, want %v", got, tt.wantAvailable)
			}
			if got := m.ZapVersion(); got != tt.wantVersion {
				t.Errorf("ZapVersion() = %q, want %q", got, tt.wantVersion)
			}
		})
	}
}
