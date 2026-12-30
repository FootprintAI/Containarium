package modelgateway

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A failed Gemini call must not add a meter row under the model name the
// caller put in the path: that name is unverified, and each new one would be
// kept for the life of the daemon.
func TestGateway_Gemini_FailedCallDoesNotTakeModelFromPath(t *testing.T) {
	for name, tc := range map[string]struct{ contentType, body string }{
		"json error":     {"application/json", `{"error":{"code":404}}`},
		"streamed error": {"text/event-stream", "data: {\"usageMetadata\":{\"promptTokenCount\":1}}\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer up.Close()

			secret := []byte("s")
			providers := DefaultProviders()
			providers["gemini"].UpstreamURL = up.URL
			gw := New(Config{Secret: secret, Providers: providers, ProviderKeys: map[string]string{"gemini": "GKEY"}})
			srv := httptest.NewServer(gw.Handler())
			defer srv.Close()
			tok, err := MintToken(secret, GatewayClaims{Tenant: "t", Provider: "gemini"}, time.Minute)
			if err != nil {
				t.Fatal(err)
			}

			for i := range 5 {
				url := fmt.Sprintf("%s/v1/model/gemini/v1beta/models/made-up-%d:generateContent", srv.URL, i)
				req, err := http.NewRequest(http.MethodPost, url, strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("x-goog-api-key", tok)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNotFound {
					t.Fatalf("status = %d, want the upstream's 404", resp.StatusCode)
				}
			}

			rows := gw.Meter().Snapshot()
			for _, r := range rows {
				if r.Model != "" {
					t.Errorf("failed call metered under caller-chosen model %q", r.Model)
				}
			}
			if len(rows) > 1 {
				t.Errorf("meter rows = %d, want at most 1", len(rows))
			}
		})
	}
}
