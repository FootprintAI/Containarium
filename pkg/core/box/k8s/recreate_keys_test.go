//go:build k8s

package k8s

import (
	"context"
	"errors"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"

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

// In gateway mode a re-create that carries no key list keeps the route's
// client keys too: the gateway route is programmed from the recorded client
// keys, not from the empty list, so access through the gateway is kept.
func TestRecreateWithoutKeysKeepsGatewayRouteKeys(t *testing.T) {
	b, _, _ := gatewayUpstreamBackend()
	createWithKeys(t, b, oldAgentKey)
	if got := pipeFromKeys(t, b, "alice"); got != oldAgentKey+"\n" {
		t.Fatalf("setup: route keys = %q, want the agent key", got)
	}

	createWithKeys(t, b)

	if got := pipeFromKeys(t, b, "alice"); got != oldAgentKey+"\n" {
		t.Errorf("route keys after a re-create without keys = %q, want the recorded key kept", got)
	}
	if got := tenantSecretData(t, b, clientKeysKey); got != oldAgentKey+"\n" {
		t.Errorf("client_keys = %q, want the stored key kept", got)
	}
}

// A re-create that carries keys still replaces the route's keys.
func TestRecreateReplacesGatewayRouteKeys(t *testing.T) {
	b, _, _ := gatewayUpstreamBackend()
	createWithKeys(t, b, oldAgentKey)
	createWithKeys(t, b, newAgentKey)

	if got := pipeFromKeys(t, b, "alice"); got != newAgentKey+"\n" {
		t.Errorf("route keys = %q, want only the new key", got)
	}
}

// A first create without keys programs a route with no client keys, as before.
func TestFirstCreateWithoutKeysProgramsEmptyRoute(t *testing.T) {
	b, _, _ := gatewayUpstreamBackend()
	createWithKeys(t, b)

	if got := pipeFromKeys(t, b, "alice"); got != "" {
		t.Errorf("route keys = %q, want none", got)
	}
}

// When the stored keys cannot be read, a re-create without keys fails and
// leaves the route as it is, instead of programming it with no keys.
func TestRecreateWithoutKeysFailsWhenStoredKeysUnreadable(t *testing.T) {
	b, cs, _ := gatewayUpstreamBackend()
	createWithKeys(t, b, oldAgentKey)

	cs.PrependReactor("get", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.(k8stesting.GetAction).GetName() == secretName("alice") {
			return true, nil, errors.New("apiserver unavailable")
		}
		return false, nil, nil
	})
	if _, err := b.Create(context.Background(), box.BoxSpec{Ref: box.BoxRef{Tenant: "alice"}, Image: "x"}); err == nil {
		t.Fatal("Create succeeded although the stored keys could not be read")
	}
	if got := pipeFromKeys(t, b, "alice"); got != oldAgentKey+"\n" {
		t.Errorf("route keys = %q, want the route left alone", got)
	}
}

// Two creates for a new tenant can both find no Secret. The one whose Create
// gets AlreadyExists must still end with its keys stored, not only on the route.
func TestCreateStoresKeysWhenSecretAppearsConcurrently(t *testing.T) {
	b, cs, _ := gatewayUpstreamBackend()
	raced := false
	cs.PrependReactor("get", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if raced || a.(k8stesting.GetAction).GetName() != secretName("alice") {
			return false, nil, nil
		}
		// The other create wins between this Get and the Create that follows.
		raced = true
		other := secretObject("tenant-alice", "alice", b.boxAuthorizedKeys([]string{oldAgentKey}), []string{oldAgentKey})
		if err := cs.Tracker().Add(other); err != nil {
			t.Fatalf("seed the concurrent secret: %v", err)
		}
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, secretName("alice"))
	})

	createWithKeys(t, b, newAgentKey)

	if got := tenantSecretData(t, b, clientKeysKey); got != newAgentKey+"\n" {
		t.Errorf("client_keys = %q, want the keys of the create that returned last", got)
	}
	if got := pipeFromKeys(t, b, "alice"); got != newAgentKey+"\n" {
		t.Errorf("route keys = %q, want the same keys as the Secret", got)
	}
}
