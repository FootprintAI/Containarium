package server

import "testing"

func TestValidateSubmitRemoteURL(t *testing.T) {
	for _, bad := range []string{
		"--upload-pack=touch /tmp/x/proj.git",
		"-oProxyCommand=x/p.git",
		"ext::sh -c id/p.git",
		"fd::3/p.git",
		"file:///etc/p.git",
		"ssh://git@host/p.git",
		"https:///p.git",
		"https://h/p .git",
		"",
	} {
		if err := validateSubmitRemoteURL(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	for _, good := range []string{"https://github.com/acme/widgets.git", "http://gitlab.internal:8080/g/p.git"} {
		if err := validateSubmitRemoteURL(good); err != nil {
			t.Errorf("%q rejected: %v", good, err)
		}
	}
}

func TestRemoteURLForOptionInjectionIsRejected(t *testing.T) {
	// base_url "--upload-pack=cmd" yields a remote git would parse as an option.
	got := remoteURLFor(0, "--upload-pack=touch /tmp/pwn #", "acme/widgets")
	if validateSubmitRemoteURL(got) == nil {
		t.Fatalf("option-shaped remote %q passed validation", got)
	}
}
