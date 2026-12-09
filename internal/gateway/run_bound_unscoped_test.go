package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/auth"
)

// The hand-written routes make the RequireScope decision themselves, so each
// must refuse a run-bound token that has no scopes claim.
func TestHandWrittenRoutes_RefuseRunTokenWithoutScopes(t *testing.T) {
	t.Setenv("CONTAINARIUM_STRICT_SCOPES", "")

	t.Run("label route", func(t *testing.T) {
		tm, h, _ := labelGuardFixture(t)
		tok, _, err := tm.GenerateDelegatedTokenWithRun("bob", []string{}, time.Hour, nil, auth.RunBinding{RunID: "run-1"})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, labelReq(tok))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
	})

	t.Run("clamav export", func(t *testing.T) {
		code, _ := authorizeClamavExport(&auth.Claims{Username: "bob", RunID: "run-1"}, "bob-container")
		if code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", code)
		}
	})
}
