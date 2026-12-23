//go:build k8s

package k8s

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/footprintai/containarium/pkg/core/box"
)

const (
	oldAgentKey = "ssh-ed25519 OLDKEY agent@laptop"
	newAgentKey = "ssh-ed25519 NEWKEY agent@laptop"
)

func createWithKeys(t *testing.T, b *Backend, keys ...string) {
	t.Helper()
	if _, err := b.Create(context.Background(), box.BoxSpec{Ref: box.BoxRef{Tenant: "alice"}, Image: "x", SSHKeys: keys}); err != nil {
		t.Fatalf("Create: %v", err)
	}
}

func tenantSecretData(t *testing.T, b *Backend, field string) string {
	t.Helper()
	sec, err := b.clientset.CoreV1().Secrets("tenant-alice").Get(context.Background(), secretName("alice"), metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get secret: %v", err)
	}
	return string(sec.Data[field])
}

// A re-create with a different key list replaces the keys in the Secret, so a
// key the caller dropped no longer authenticates (direct mode: the box itself
// authorizes the agent keys).
func TestRecreateReplacesKeysDirectMode(t *testing.T) {
	b, _, _ := testBackend()
	createWithKeys(t, b, oldAgentKey)
	createWithKeys(t, b, newAgentKey)

	for _, field := range []string{authorizedKeysKey, clientKeysKey} {
		if got := tenantSecretData(t, b, field); got != newAgentKey+"\n" {
			t.Errorf("%s = %q, want only the new key", field, got)
		}
	}
}

// In gateway mode the box authorizes the gateway key, and only the recorded
// client keys change.
func TestRecreateReplacesClientKeysGatewayMode(t *testing.T) {
	b, _, _ := gatewayUpstreamBackend()
	createWithKeys(t, b, oldAgentKey)
	createWithKeys(t, b, newAgentKey)

	if got := tenantSecretData(t, b, clientKeysKey); got != newAgentKey+"\n" {
		t.Errorf("client_keys = %q, want only the new key", got)
	}
	if got := tenantSecretData(t, b, authorizedKeysKey); got != "ssh-ed25519 GATEWAYPUB gateway\n" {
		t.Errorf("authorized_keys = %q, want the gateway key unchanged", got)
	}
}

// A re-create with the same keys writes nothing.
func TestRecreateWithSameKeysDoesNotWrite(t *testing.T) {
	b, cs, _ := testBackend()
	createWithKeys(t, b, oldAgentKey)
	cs.ClearActions()
	createWithKeys(t, b, oldAgentKey)

	for _, a := range cs.Actions() {
		if a.GetResource().Resource == "secrets" && a.GetVerb() != "get" {
			t.Errorf("unexpected secret %s on a re-create with unchanged keys", a.GetVerb())
		}
	}
}

// A re-create that carries no key list leaves the stored keys alone, so it
// cannot strip access from a running box.
func TestRecreateWithoutKeysKeepsStoredKeys(t *testing.T) {
	b, _, _ := testBackend()
	createWithKeys(t, b, oldAgentKey)
	createWithKeys(t, b)

	if got := tenantSecretData(t, b, clientKeysKey); got != oldAgentKey+"\n" {
		t.Errorf("client_keys = %q, want the stored key kept", got)
	}
}
