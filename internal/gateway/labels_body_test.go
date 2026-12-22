package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A body the guard cannot inspect must never reach the handler, which decodes
// more leniently than the guard does.
func TestGuardLabelRoute_UninspectableBodyIsRejected(t *testing.T) {
	tm, h, reached := labelGuardFixture(t)
	tok, err := tm.GenerateAccessToken("bob", []string{"user"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"cloud_org_id", "cloud_container_id", "guacamole-connection-id"} {
		for _, method := range []string{http.MethodPut, http.MethodPost} {
			*reached = false
			r := httptest.NewRequest(method, "/v1/containers/bob/labels", strings.NewReader(`{"labels":{"`+key+`":"v"}}x`))
			r.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if *reached || rec.Code != http.StatusBadRequest {
				t.Errorf("%s %s: reached=%v code=%d, want rejected with 400", method, key, *reached, rec.Code)
			}
		}
	}
}
