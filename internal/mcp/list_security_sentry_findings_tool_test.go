package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// #3937: list_security_sentry_findings pages like `containarium security
// findings --page-token`: page_token is forwarded, and nextPageToken reaches
// the agent so it knows more findings follow.
func TestListSecuritySentryFindingsTool_Pages(t *testing.T) {
	const next = "eyJ2IjoxLCJ0IjoxLCJpIjo3fQ"
	var gotPath string
	var gotToken []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		token := r.URL.Query().Get("page_token")
		gotToken = append(gotToken, token)
		body := `{"findings":[{"id":"7","rule":"THREAT_RULE_ID_DENY_BURST","severity":"THREAT_SEVERITY_MEDIUM","tenantId":"org","state":"FINDING_STATE_OPEN","count":"1","evidence":{}}]`
		if token == "" {
			body += `,"nextPageToken":"` + next + `"`
		}
		_, _ = w.Write([]byte(body + "}"))
	}))
	defer srv.Close()
	client := NewClient(srv.URL, "tok")

	out, err := handleListSecuritySentryFindings(client, map[string]interface{}{"limit": float64(1)})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	var first ListSentryFindingsResponse
	if err := json.Unmarshal([]byte(out), &first); err != nil {
		t.Fatalf("first page output is not the response JSON: %v\n%s", err, out)
	}
	if gotPath != "/v1/security/findings" || first.NextPageToken != next || len(first.Findings) != 1 || first.Findings[0].Rule != "DENY_BURST" {
		t.Errorf("first page: path %q, response %+v; want nextPageToken %q and the DENY_BURST finding", gotPath, first, next)
	}

	out, err = handleListSecuritySentryFindings(client, map[string]interface{}{"limit": float64(1), "page_token": first.NextPageToken})
	if err != nil {
		t.Fatalf("second page: %v", err)
	}
	var last ListSentryFindingsResponse
	if err := json.Unmarshal([]byte(out), &last); err != nil {
		t.Fatalf("second page output is not the response JSON: %v\n%s", err, out)
	}
	if len(gotToken) != 2 || gotToken[0] != "" || gotToken[1] != next {
		t.Errorf("page_token sent = %q, want none, then %q", gotToken, next)
	}
	if last.NextPageToken != "" {
		t.Errorf("last page: nextPageToken = %q, want none", last.NextPageToken)
	}
}
