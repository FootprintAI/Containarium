package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuthorizedKeysRelaysTrustSignatureVerbatim(t *testing.T) {
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	h := ServeAuthorizedKeys(t.TempDir(), nil,
		func() (string, string, bool) { return "ssh-ed25519 AAAA ca\n", "v1", true },
		WithTrustSignature(func() ([]byte, string, time.Time, bool) { return []byte("sig"), "k1", at, true }))
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, "/authorized-keys", nil))
	var got KeysResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.SSHTrustSignature != "c2ln" || got.SSHTrustKeyID != "k1" || got.SSHTrustIssuedAt != "2026-12-21T12:00:00Z" {
		t.Fatalf("signature not relayed: %+v", got)
	}

	// No signature provider (or an unsigned bundle): fields stay absent.
	h = ServeAuthorizedKeys(t.TempDir(), nil, func() (string, string, bool) { return "ssh-ed25519 AAAA ca\n", "v1", true })
	w = httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, "/authorized-keys", nil))
	got = KeysResponse{}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got.SSHTrustSignature != "" || got.SSHTrustKeyID != "" {
		t.Fatalf("unsigned bundle must carry no signature: %+v", got)
	}
}
