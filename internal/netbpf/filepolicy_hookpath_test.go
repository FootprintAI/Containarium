package netbpf

import (
	"slices"
	"testing"
)

func TestChooseFileHookPath(t *testing.T) {
	for _, c := range []struct {
		name, lsms string
		want       FileHookPath
	}{
		{"bpf active", "lockdown,capability,yama,apparmor,bpf\n", FileHookPathBPFLSM},
		{"bpf only", "bpf", FileHookPathBPFLSM},
		{"bpf absent", "lockdown,capability,landlock,yama,apparmor", FileHookPathFmodRet},
		{"a name that merely contains bpf", "capability,bpfilter", FileHookPathFmodRet},
		{"unreadable list", "", FileHookPathFmodRet},
	} {
		if got := chooseFileHookPath(c.lsms); got != c.want {
			t.Errorf("%s: chooseFileHookPath(%q) = %v, want %v", c.name, c.lsms, got, c.want)
		}
	}
}

func TestFileHookPrograms(t *testing.T) {
	if got := fileHookPrograms(FileHookPathFmodRet); !slices.Equal(got, []string{"deny_open", "deny_exec", "deny_mmap", "deny_mprotect"}) {
		t.Errorf("fmod_ret programs = %v", got)
	}
	if got := fileHookPrograms(FileHookPathBPFLSM); !slices.Equal(got, []string{"lsm_deny_open", "lsm_deny_exec", "lsm_deny_mmap", "lsm_deny_mprotect"}) {
		t.Errorf("bpf-lsm programs = %v", got)
	}
	if FileHookPathFmodRet.String() != "fmod_ret" || FileHookPathBPFLSM.String() != "bpf-lsm" {
		t.Errorf("names = %q, %q", FileHookPathFmodRet, FileHookPathBPFLSM)
	}
}
