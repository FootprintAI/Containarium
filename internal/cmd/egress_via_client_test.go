//go:build !windows

package cmd

import "testing"

// The SOCKS proxy asks for a password unless the operator opts out: the flag
// defaults to off, and without it the command builds credentials.
func TestEgressViaClientAsksForSOCKSPasswordByDefault(t *testing.T) {
	f := egressViaClientCmd.Flags().Lookup("socks-no-auth")
	if f == nil {
		t.Fatal("--socks-no-auth is not registered")
	}
	if f.DefValue != "false" {
		t.Errorf("--socks-no-auth defaults to %q, want false", f.DefValue)
	}

	auth, err := evcSOCKSAuth(false)
	if err != nil {
		t.Fatal(err)
	}
	if auth == nil || auth.Username == "" || auth.Password == "" {
		t.Fatalf("default credentials = %+v, want a username and a password", auth)
	}

	auth, err = evcSOCKSAuth(true)
	if err != nil {
		t.Fatal(err)
	}
	if auth != nil {
		t.Error("--socks-no-auth still built credentials")
	}
}
