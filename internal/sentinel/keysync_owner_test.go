package sentinel

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/footprintai/containarium/internal/gateway"
)

// ownerStore is a KeyStore with claims persisted under a temp dir.
func ownerStore(t *testing.T, claims string) *KeyStore {
	t.Helper()
	ks := NewKeyStore()
	ks.claimsPath = claims
	return ks
}

// seed sets a backend's trust rank (prio < 0 leaves it unset) and the logins
// it lists.
func seed(ks *KeyStore, id string, prio int, logins ...string) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	bk := &backendKeys{backendID: id, backendIP: "10.0.0." + id}
	if prio >= 0 {
		bk.priority, bk.prioritySet = prio, true
	}
	for _, l := range logins {
		bk.users = append(bk.users, gateway.UserKeys{Username: l, AuthorizedKeys: "ssh-ed25519 AAAA " + id})
	}
	ks.backends[id] = bk
}

// apply runs what Apply does around the file writes: resolve, then record.
func apply(ks *KeyStore) map[string]string {
	routes := ks.resolveRoutes()
	ks.recordClaims(routes)
	out := map[string]string{}
	for _, r := range routes {
		out[r.username] = r.backendID
	}
	return out
}

// mustRoute fails unless login is routed to want by Apply's rule and by
// BackendForLogin, which must never disagree.
func mustRoute(t *testing.T, ks *KeyStore, routes map[string]string, login, want string) {
	t.Helper()
	if got := routes[login]; got != want {
		t.Errorf("%s is routed to %q, want %q", login, got, want)
	}
	if got, ok := ks.BackendForLogin(login); !ok || got != want {
		t.Errorf("BackendForLogin(%s) = %q, %v, want %q", login, got, ok, want)
	}
}

// A backend that sorts first, or lists a login another backend lists, cannot
// take it from a more trusted backend.
func TestLoginOwner_MoreTrustedBackendWinsRegardlessOfID(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "aaa-byoc", 10, "alice", "mallory")
	seed(ks, "zzz-gcp", 0, "alice")
	routes := apply(ks)
	mustRoute(t, ks, routes, "alice", "zzz-gcp")
	mustRoute(t, ks, routes, "mallory", "aaa-byoc")
}

// Among equally trusted backends the one that holds a login keeps it when
// another starts listing it, including across a restart.
func TestLoginOwner_HolderKeepsLoginAgainstALaterLister(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-victim", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-victim")

	// A backend that sorts earlier now lists the same login.
	seed(ks, "a-attacker", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-victim")

	// A restart loses memory but not the claim.
	restarted := ownerStore(t, claims)
	seed(restarted, "b-victim", 10, "alice")
	seed(restarted, "a-attacker", 10, "alice")
	mustRoute(t, restarted, apply(restarted), "alice", "b-victim")
}

// Without the persisted claim the same two backends fall back to the lowest
// id, which is what a restart used to do.
func TestLoginOwner_NoClaimFallsBackToLowestID(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-victim", 10, "alice")
	seed(ks, "a-attacker", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "a-attacker")
}

// A login a backend stops listing (box moved or deleted) is free again, and the
// new holder keeps it when the first backend lists it again.
func TestLoginOwner_ReleasedWhenHolderStopsListing(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "b-old", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "b-old")

	seed(ks, "b-old", 10) // the box moved away
	seed(ks, "c-new", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "c-new")

	seed(ks, "b-old", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "c-new")
}

// Stickiness never beats trust: a more trusted backend takes a login from a
// less trusted holder.
func TestLoginOwner_TrustBeatsAnExistingClaim(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "tunnel", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "tunnel")
	seed(ks, "gcp", 0, "alice")
	mustRoute(t, ks, apply(ks), "alice", "gcp")
}

// A backend whose priority was never set ranks below every backend that has
// one, even when its id sorts first.
func TestLoginOwner_UnsetPriorityRanksLast(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "aaa-unranked", -1, "alice")
	seed(ks, "zzz-tunnel", 10, "alice")
	mustRoute(t, ks, apply(ks), "alice", "zzz-tunnel")
}

// Claims hold exactly the logins now routed, and an unreadable file is
// treated as empty instead of failing or routing differently.
func TestLoginOwner_ClaimsFileHoldsOnlyLiveLoginsAndToleratesCorruption(t *testing.T) {
	claims := filepath.Join(t.TempDir(), "claims.json")
	ks := ownerStore(t, claims)
	seed(ks, "b-one", 10, "alice", "bob")
	apply(ks)
	seed(ks, "b-one", 10, "alice")
	apply(ks)
	raw, err := os.ReadFile(claims)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); got != `{"alice":"b-one"}` {
		t.Errorf("claims file = %s, want only alice", got)
	}
	if fi, _ := os.Stat(claims); fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("claims file mode = %v, want owner-only", fi.Mode().Perm())
	}

	if err := os.WriteFile(claims, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := ownerStore(t, claims)
	seed(broken, "b-one", 10, "alice")
	seed(broken, "a-two", 10, "alice")
	mustRoute(t, broken, apply(broken), "alice", "a-two") // empty claims: lowest id
}

// Every login still yields exactly one route even when several backends list
// it, and a backend listing the same login twice does not duplicate it.
func TestLoginOwner_OneRoutePerLogin(t *testing.T) {
	ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
	seed(ks, "a", 10, "alice", "alice", "bob")
	seed(ks, "b", 10, "alice", "bob", "carol")
	routes := ks.resolveRoutes()
	seen := map[string]int{}
	for _, r := range routes {
		seen[r.username]++
	}
	for _, login := range []string{"alice", "bob", "carol"} {
		if seen[login] != 1 {
			t.Errorf("%s has %d routes, want 1", login, seen[login])
		}
	}
}
