package sentinel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"encoding/json"
	"github.com/footprintai/containarium/internal/sshtrust"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/gateway"
)

func TestKeyStore_Sync(t *testing.T) {
	// Mock backend server
	mockKeys := gateway.KeysResponse{
		Keys: []gateway.UserKeys{
			{Username: "alice", AuthorizedKeys: "ssh-ed25519 AAAA_alice alice@laptop"},
			{Username: "bob", AuthorizedKeys: "ssh-rsa AAAA_bob bob@workstation"},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authorized-keys" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mockKeys)
	}))
	defer srv.Close()

	// Parse host:port from test server URL
	host := srv.Listener.Addr().String()
	parts := strings.Split(host, ":")
	ip := parts[0]
	// httptest uses a dynamic port, we pass the full URL differently
	// For simplicity, use the full host as backendIP and port 0

	ks := NewKeyStore()

	// We need to test with the actual URL the mock server provides
	// Sync expects backendIP:httpPort, but our mock is on localhost:random
	// Let's test the response parsing logic directly
	client := &http.Client{}
	resp, err := client.Get(srv.URL + "/authorized-keys")
	if err != nil {
		t.Fatalf("failed to GET: %v", err)
	}
	defer resp.Body.Close()

	var keysResp gateway.KeysResponse
	if err := json.NewDecoder(resp.Body).Decode(&keysResp); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if len(keysResp.Keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keysResp.Keys))
	}

	_ = ip // used above
	_ = ks
}

func TestKeyStore_Apply(t *testing.T) {
	// Use temp directory instead of real /etc/sshpiper
	tmpDir := t.TempDir()

	// Override the config paths for testing
	origConfigFile := sshpiperConfigFile
	origUsersDir := sshpiperUsersDir
	origUpstreamKey := sshpiperUpstreamKey
	defer func() {
		// These are constants, so we can't actually restore them,
		// but we test Apply logic via direct file inspection
		_ = origConfigFile
		_ = origUsersDir
		_ = origUpstreamKey
	}()

	// Test the YAML generation logic directly
	users := []gateway.UserKeys{
		{Username: "alice", AuthorizedKeys: "ssh-ed25519 AAAA_alice alice@laptop"},
		{Username: "bob", AuthorizedKeys: "ssh-rsa AAAA_bob bob@workstation"},
	}

	// Write per-user authorized_keys (mimicking Apply)
	usersDir := filepath.Join(tmpDir, "users")
	for _, u := range users {
		userDir := filepath.Join(usersDir, u.Username)
		if err := os.MkdirAll(userDir, 0755); err != nil {
			t.Fatal(err)
		}
		akPath := filepath.Join(userDir, "authorized_keys")
		if err := os.WriteFile(akPath, []byte(u.AuthorizedKeys+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Verify files exist
	for _, u := range users {
		akPath := filepath.Join(usersDir, u.Username, "authorized_keys")
		data, err := os.ReadFile(akPath)
		if err != nil {
			t.Errorf("failed to read authorized_keys for %s: %v", u.Username, err)
			continue
		}
		if !strings.Contains(string(data), u.AuthorizedKeys) {
			t.Errorf("authorized_keys for %s missing expected content", u.Username)
		}
	}
}

func TestKeyStore_YAMLConfigGeneration(t *testing.T) {
	users := []gateway.UserKeys{
		{Username: "alice", AuthorizedKeys: "ssh-ed25519 AAAA_alice"},
		{Username: "bob", AuthorizedKeys: "ssh-rsa AAAA_bob"},
	}
	backendIP := "192.0.2.15"

	// Simulate the YAML generation from Apply()
	var lines []string
	lines = append(lines, `version: "1.0"`)
	lines = append(lines, "pipes:")

	for _, u := range users {
		akPath := filepath.Join("/etc/sshpiper/users", u.Username, "authorized_keys")
		lines = append(lines, "  - from:")
		lines = append(lines, "      - username: \""+u.Username+"\"")
		lines = append(lines, "        authorized_keys:")
		lines = append(lines, "          - "+akPath)
		lines = append(lines, "    to:")
		lines = append(lines, "      host: "+backendIP+":22")
		lines = append(lines, "      username: \""+u.Username+"\"")
		lines = append(lines, "      known_hosts: /etc/sshpiper/known_hosts")
		lines = append(lines, "      private_key: /etc/sshpiper/upstream_key")
	}

	yaml := strings.Join(lines, "\n")

	// Verify structure
	if !strings.Contains(yaml, `version: "1.0"`) {
		t.Error("YAML missing version")
	}
	if !strings.Contains(yaml, "username: \"alice\"") {
		t.Error("YAML missing alice")
	}
	if !strings.Contains(yaml, "username: \"bob\"") {
		t.Error("YAML missing bob")
	}
	if !strings.Contains(yaml, "host: 192.0.2.15:22") {
		t.Error("YAML missing backend host")
	}
	if !strings.Contains(yaml, "known_hosts: /etc/sshpiper/known_hosts") {
		t.Error("YAML missing backend known_hosts")
	}
	if !strings.Contains(yaml, "private_key: /etc/sshpiper/upstream_key") {
		t.Error("YAML missing upstream key path")
	}

	// Count pipes (should be 2)
	pipeCount := strings.Count(yaml, "  - from:")
	if pipeCount != 2 {
		t.Errorf("expected 2 pipes, got %d", pipeCount)
	}

	t.Logf("Generated YAML:\n%s", yaml)
}

func TestKeyStore_SyncedCount(t *testing.T) {
	ks := NewKeyStore()

	if ks.SyncedCount() != 0 {
		t.Errorf("expected 0 synced count, got %d", ks.SyncedCount())
	}

	if !ks.LastSync().IsZero() {
		t.Error("expected zero last sync time")
	}

	if ks.LastSyncErr() != nil {
		t.Error("expected nil last sync error")
	}
}

func TestKeyStore_SyncError(t *testing.T) {
	ks := NewKeyStore()

	// Sync to a non-existent server
	err := ks.Sync("test", "192.0.2.1", 99999)
	if err == nil {
		t.Error("expected error when syncing to unreachable server")
	}

	if ks.LastSyncErr() == nil {
		t.Error("expected LastSyncErr to be set after failed sync")
	}
}

func TestKeyStore_PushSentinelKey(t *testing.T) {
	// Mock backend that accepts sentinel key
	var receivedKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authorized-keys/sentinel" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req gateway.SentinelKeyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		receivedKey = req.PublicKey
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"updated": 3}`))
	}))
	defer srv.Close()

	// Create a temp upstream key
	tmpDir := t.TempDir()
	pubKeyPath := filepath.Join(tmpDir, "upstream_key.pub")
	testKey := "ssh-ed25519 AAAA_test_sentinel_key sentinel@test"
	if err := os.WriteFile(pubKeyPath, []byte(testKey+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// We can't easily test PushSentinelKey since it reads from a hardcoded path,
	// but we can test the server-side acceptance
	t.Logf("Mock server would receive key: %s", testKey)
	t.Logf("Mock server URL: %s", srv.URL)

	// Verify the mock server works
	_ = receivedKey
}

// TestRenderSSHPiperConfig pins the generated sshpiper YAML directly (the real
// function, not a mirror). The no-CA case must be byte-identical to the
// historical output — Apply skips the rewrite when bytes are unchanged, so any
// drift there would churn the live config. The CA case is additive: every pipe
// gains trusted_user_ca_keys while keeping its authorized_keys.
func TestRenderSSHPiperConfig(t *testing.T) {
	routes := []userRoute{
		{username: "alice", authorizedKeys: "ssh-ed25519 AAAA_alice", backendIP: "192.0.2.15"},
		{username: "bob", authorizedKeys: "ssh-rsa AAAA_bob", backendIP: "192.0.2.15"},
	}

	t.Run("no CA installed — authorized keys with backend host pins", func(t *testing.T) {
		const golden = `version: "1.0"
pipes:
  - from:
      - username: "alice"
        authorized_keys:
          - /etc/sshpiper/users/alice/authorized_keys
    to:
      host: 192.0.2.15:22
      username: "alice"
      known_hosts: /etc/sshpiper/known_hosts
      private_key: /etc/sshpiper/upstream_key
  - from:
      - username: "bob"
        authorized_keys:
          - /etc/sshpiper/users/bob/authorized_keys
    to:
      host: 192.0.2.15:22
      username: "bob"
      known_hosts: /etc/sshpiper/known_hosts
      private_key: /etc/sshpiper/upstream_key
`
		if got := string(renderSSHPiperConfig(routes, "")); got != golden {
			t.Errorf("no-CA output drifted from pinned-host config.\n--- got ---\n%s\n--- want ---\n%s", got, golden)
		}
	})

	t.Run("CA installed — additive: every pipe trusts the CA and keeps authorized_keys", func(t *testing.T) {
		const caPath = "/etc/sshpiper/trusted_user_ca_keys"
		out := string(renderSSHPiperConfig(routes, caPath))
		if c := strings.Count(out, "trusted_user_ca_keys:"); c != len(routes) {
			t.Errorf("expected trusted_user_ca_keys in each of %d pipes, got %d", len(routes), c)
		}
		if c := strings.Count(out, "- "+caPath); c != len(routes) {
			t.Errorf("expected the CA keys path in each of %d pipes, got %d", len(routes), c)
		}
		if c := strings.Count(out, "authorized_keys:"); c != len(routes) {
			t.Errorf("authorized_keys must be retained in each pipe (additive), got %d", c)
		}
		// The CA line belongs inside the `from:` matcher, before `to:`.
		fromIdx := strings.Index(out, "trusted_user_ca_keys:")
		toIdx := strings.Index(out, "    to:")
		if fromIdx < 0 || toIdx < 0 || fromIdx > toIdx {
			t.Error("trusted_user_ca_keys must appear within the from: block, before to:")
		}
	})
}

// syncTestServer starts an httptest server serving resp from /authorized-keys
// and returns the (ip, port) to pass to KeyStore.Sync.
func syncTestServer(t *testing.T, resp gateway.KeysResponse) (ip string, port int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authorized-keys" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split test server addr: %v", err)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse test server port: %v", err)
	}
	return host, p
}

// TestKeyStore_Sync_CachesTrustBundle is the core cloud#1928 regression
// guard on the relay's pull side: a backend's /authorized-keys response
// carrying a trust bundle must be cached on the KeyStore, and a second Sync
// from the SAME version must be a cheap no-op (content untouched, so a
// caller polling this in a tight loop isn't doing wasted work).
func TestKeyStore_Sync_CachesTrustBundle(t *testing.T) {
	resp := gateway.KeysResponse{
		Keys:              []gateway.UserKeys{{Username: "alice", AuthorizedKeys: "ssh-ed25519 AAAA_alice"}},
		TrustedUserCAKeys: "# kid=ca-1 (active)\nssh-ed25519 AAAA_ca\n",
		SSHTrustVersion:   "v1",
	}
	ip, port := syncTestServer(t, resp)

	ks := NewKeyStore()
	if err := ks.Sync("backend-1", ip, port); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	ks.mu.RLock()
	content, version := ks.caTrustContent, ks.caTrustVersion
	ks.mu.RUnlock()
	if version != "v1" {
		t.Errorf("caTrustVersion = %q, want %q", version, "v1")
	}
	if !strings.Contains(content, "AAAA_ca") {
		t.Errorf("caTrustContent = %q, want it to carry the relayed bundle", content)
	}
}

// TestKeyStore_Sync_RefusesEmptyTrustBundle pins the safety refusal on the
// pull side (mirrors internal/cloud's refusal on the fetch side): a backend
// whose response omits the bundle — not yet cloud-enrolled, not yet
// heartbeated, or an older daemon build — must never clear an already-cached
// good bundle.
func TestKeyStore_Sync_RefusesEmptyTrustBundle(t *testing.T) {
	ks := NewKeyStore()
	ks.caTrustContent = "# kid=ca-1 (active)\nssh-ed25519 AAAA_ca\n"
	ks.caTrustVersion = "v1"

	ip, port := syncTestServer(t, gateway.KeysResponse{
		Keys: []gateway.UserKeys{{Username: "alice", AuthorizedKeys: "ssh-ed25519 AAAA_alice"}},
		// TrustedUserCAKeys/SSHTrustVersion left zero-valued.
	})
	if err := ks.Sync("backend-1", ip, port); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if ks.caTrustVersion != "v1" || !strings.Contains(ks.caTrustContent, "AAAA_ca") {
		t.Errorf("cached bundle was cleared by an empty response: content=%q version=%q", ks.caTrustContent, ks.caTrustVersion)
	}
}

// TestWriteCATrustBundleFile covers writeCATrustBundleFile directly (the
// applyCATrustBundle helper this delegates to targets the real
// /etc/sshpiper path, which a test can't write to).
func TestWriteCATrustBundleFile(t *testing.T) {
	t.Run("no-op with nothing cached", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "trusted_user_ca_keys")
		if err := writeCATrustBundleFile(path, "", ""); err != nil {
			t.Fatalf("writeCATrustBundleFile: %v", err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expected no file to be created, stat err = %v", err)
		}
	})

	t.Run("writes a new file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "trusted_user_ca_keys")
		content := "# kid=ca-1 (active)\nssh-ed25519 AAAA_ca\n"
		if err := writeCATrustBundleFile(path, content, "v1"); err != nil {
			t.Fatalf("writeCATrustBundleFile: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read written file: %v", err)
		}
		if string(got) != content {
			t.Errorf("file content = %q, want %q", got, content)
		}
	})

	t.Run("skips rewrite when content already matches", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "trusted_user_ca_keys")
		content := "# kid=ca-1 (active)\nssh-ed25519 AAAA_ca\n"
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeCATrustBundleFile(path, content, "v1"); err != nil {
			t.Fatalf("writeCATrustBundleFile: %v", err)
		}
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		// A real rewrite always goes through CreateTemp+Rename, which changes
		// the inode (and, on most filesystems, mtime) even for identical
		// bytes. Same mtime is the cheapest reliable "we did not touch it".
		if !before.ModTime().Equal(after.ModTime()) {
			t.Error("file was rewritten despite content already matching")
		}
	})

	t.Run("overwrites stale content on a version change", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "trusted_user_ca_keys")
		if err := os.WriteFile(path, []byte("# kid=ca-1 (active)\nssh-ed25519 AAAA_old\n"), 0644); err != nil {
			t.Fatal(err)
		}
		newContent := "# kid=ca-2 (active)\nssh-ed25519 AAAA_new\n"
		if err := writeCATrustBundleFile(path, newContent, "v2"); err != nil {
			t.Fatalf("writeCATrustBundleFile: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != newContent {
			t.Errorf("file content = %q, want the new bundle %q", got, newContent)
		}
	})
}

func TestSyncedUsernameRejectsPathAndYAMLTricks(t *testing.T) {
	bad := []string{"", "..", ".", "../../../root/.ssh", "a/b", `a\b`, ".hidden", "a b", "a\nb", "a\x00b", "x: y\n- z", strings.Repeat("a", 129)}
	for _, n := range bad {
		if validSyncedUsername(n) {
			t.Errorf("username %q must be rejected", n)
		}
	}
	for _, n := range []string{"alice", "bob.smith", "a_b-c", "dev@example.com", "9lives"} {
		if !validSyncedUsername(n) {
			t.Errorf("username %q must be accepted", n)
		}
	}
	// A hostile backend's entry is dropped before it can reach the filesystem.
	got := filterValidUsers([]gateway.UserKeys{{Username: "../../../root/.ssh", AuthorizedKeys: "k"}, {Username: "ok", AuthorizedKeys: "k"}})
	if len(got) != 1 || got[0].Username != "ok" {
		t.Fatalf("filterValidUsers = %+v", got)
	}
}

func TestCABundleSource_FirstSupplierIsPinned(t *testing.T) {
	t.Setenv(caSourceEnv, "")
	ks := NewKeyStore()
	ks.ensureBackendLocked("good", "10.0.0.1")
	ks.ensureBackendLocked("rogue", "10.0.0.2")
	if ok, _ := ks.acceptCABundleLocked("good"); !ok {
		t.Fatal("first supplier must be accepted")
	}
	ks.caTrustSource = "good"
	if ok, _ := ks.acceptCABundleLocked("rogue"); ok {
		t.Fatal("a second live backend must not overwrite the pinned bundle")
	}
	if ok, _ := ks.acceptCABundleLocked("good"); !ok {
		t.Fatal("the pinned source must still be able to rotate its bundle")
	}
}

func TestCABundleSource_EnvNamesTheOnlySource(t *testing.T) {
	t.Setenv(caSourceEnv, "cloud-host")
	ks := NewKeyStore()
	if ok, _ := ks.acceptCABundleLocked("other"); ok {
		t.Fatal("non-designated backend accepted")
	}
	if ok, _ := ks.acceptCABundleLocked("cloud-host"); !ok {
		t.Fatal("designated backend refused")
	}
}

func TestRemoveBackend_RevokesItsCABundle(t *testing.T) {
	t.Setenv(caSourceEnv, "")
	ks := NewKeyStore()
	ks.ensureBackendLocked("a", "10.0.0.1")
	ks.caTrustContent, ks.caTrustVersion, ks.caTrustSource = "ssh-ed25519 AAAA ca", "v1", "a"
	ks.RemoveBackend("b") // unrelated removal changes nothing
	if ks.caTrustVersion != "v1" || ks.caTrustRevoke {
		t.Fatal("removing another backend must not touch the bundle")
	}
	ks.RemoveBackend("a")
	if ks.caTrustContent != "" || ks.caTrustVersion != "" || !ks.caTrustRevoke {
		t.Fatalf("source removal must revoke: %+v", ks)
	}
	// After the source is gone a new backend can take over.
	ks.ensureBackendLocked("c", "10.0.0.3")
	if ok, _ := ks.acceptCABundleLocked("c"); !ok {
		t.Fatal("a new backend must be able to supply once the source is gone")
	}
}

func TestRemoveManagedCATrustFile_OnlyDeletesWhatWeWrote(t *testing.T) {
	dir := t.TempDir()
	ours := filepath.Join(dir, "ours")
	if err := writeCATrustBundleFile(ours, "ssh-ed25519 AAAA ca\n", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := removeManagedCATrustFile(ours); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ours); !os.IsNotExist(err) {
		t.Fatal("managed CA file should be removed")
	}
	operator := filepath.Join(dir, "operator")
	if err := os.WriteFile(operator, []byte("ssh-ed25519 AAAA op\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := removeManagedCATrustFile(operator); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(operator); err != nil {
		t.Fatal("operator-installed CA file must be left alone")
	}
}

func signedResp(priv ed25519.PrivateKey, kid, version string, at time.Time, file string) *gateway.KeysResponse {
	sig := ed25519.Sign(priv, sshtrust.SigningPayload(version, at, file))
	return &gateway.KeysResponse{
		TrustedUserCAKeys: file, SSHTrustVersion: version,
		SSHTrustSignature: base64.StdEncoding.EncodeToString(sig), SSHTrustKeyID: kid,
		SSHTrustIssuedAt: at.UTC().Format(time.RFC3339),
	}
}

const caFile = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ca\n"
const rogueFile = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZm rogue\n"

func TestCABundle_EnforceModeIgnoresTheCourier(t *testing.T) {
	t.Setenv(caSourceEnv, "")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, rogueKey, _ := ed25519.GenerateKey(rand.Reader)
	ks := NewKeyStore()
	ks.signersLoader = func() (sshtrust.Signers, error) { return sshtrust.Signers{"k1": pub}, nil }
	now := time.Now().UTC().Truncate(time.Second)

	// A rogue backend arrives first with an unsigned, then a wrongly-signed bundle.
	ks.considerCABundleLocked("rogue", &gateway.KeysResponse{TrustedUserCAKeys: rogueFile, SSHTrustVersion: "evil"})
	ks.considerCABundleLocked("rogue", signedResp(rogueKey, "k1", "evil", now, rogueFile))
	if ks.caTrustContent != "" {
		t.Fatal("rogue CA was applied")
	}
	if got := ks.CATrustRejected(); got["unsigned"] != 1 || got["bad_signature"] != 1 {
		t.Fatalf("rejections = %v", got)
	}

	// A different backend relays the genuine bundle; that is accepted regardless of courier.
	ks.considerCABundleLocked("any-backend", signedResp(priv, "k1", "v1", now, caFile))
	if ks.caTrustContent != caFile || ks.caTrustSource != "" {
		t.Fatalf("genuine bundle not applied: %q src=%q", ks.caTrustContent, ks.caTrustSource)
	}

	// Replay of an older, validly signed bundle is refused.
	ks.considerCABundleLocked("rogue", signedResp(priv, "k1", "v0", now.Add(-time.Hour), rogueFile))
	if ks.caTrustContent != caFile {
		t.Fatal("older signed bundle replaced the current one")
	}
	if ks.CATrustRejected()["stale"] != 1 {
		t.Fatalf("rejections = %v", ks.CATrustRejected())
	}

	// Removing any backend leaves a signed bundle alone.
	ks.RemoveBackend("any-backend")
	if ks.caTrustContent != caFile || ks.caTrustRevoke {
		t.Fatal("removing a courier changed a cloud-signed bundle")
	}
}

func TestCABundle_BrokenSignersFileNeverFallsBackToLegacy(t *testing.T) {
	t.Setenv(caSourceEnv, "")
	ks := NewKeyStore()
	ks.signersLoader = func() (sshtrust.Signers, error) { return nil, errors.New("corrupt") }
	ks.considerCABundleLocked("b", &gateway.KeysResponse{TrustedUserCAKeys: rogueFile, SSHTrustVersion: "v"})
	if ks.caTrustContent != "" || ks.CATrustRejected()["signers_unusable"] != 1 {
		t.Fatal("a broken signers file must refuse bundles, not accept them")
	}
}

func TestCABundle_LegacyModeStillAcceptsPinnedSource(t *testing.T) {
	t.Setenv(caSourceEnv, "")
	ks := NewKeyStore()
	ks.signersLoader = func() (sshtrust.Signers, error) { return nil, nil }
	ks.ensureBackendLocked("a", "10.0.0.1")
	ks.considerCABundleLocked("a", &gateway.KeysResponse{TrustedUserCAKeys: caFile, SSHTrustVersion: "v1"})
	if ks.caTrustContent != caFile || ks.caTrustSource != "a" {
		t.Fatal("legacy mode regressed")
	}
}

func TestCABundle_ReplayFloorSurvivesARestart(t *testing.T) {
	t.Setenv(caSourceEnv, "")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signers := func() (sshtrust.Signers, error) { return sshtrust.Signers{"k1": pub}, nil }
	floor := filepath.Join(t.TempDir(), "ca.floor")
	now := time.Now().UTC().Truncate(time.Second)

	before := NewKeyStore()
	before.signersLoader, before.floorPath = signers, floor
	before.considerCABundleLocked("b", signedResp(priv, "k1", "v2", now, caFile))
	if before.caTrustContent != caFile {
		t.Fatal("genuine bundle not applied")
	}

	// New process: nothing in memory, only the floor file.
	after := NewKeyStore()
	after.signersLoader, after.floorPath = signers, floor
	after.considerCABundleLocked("rogue", signedResp(priv, "k1", "v1", now.Add(-time.Hour), rogueFile))
	if after.caTrustContent != "" || after.CATrustRejected()["stale"] != 1 {
		t.Fatalf("an older signed bundle was accepted after a restart: %q %v", after.caTrustContent, after.CATrustRejected())
	}
}
