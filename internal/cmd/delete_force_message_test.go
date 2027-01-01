package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// #4794: a forced delete can remove less than "the box": the daemon says so in
// its reply, so the CLI shows it.
func TestDeleteBox_ForceShowsWhatTheDaemonSaysOverHTTP(t *testing.T) {
	const reply = `Container for user alice deleted on backend remote. Only that older box was removed`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":"` + reply + `","containerName":"alice-container","unconfirmedCreateBackendId":"other"}`))
	}))
	t.Cleanup(srv.Close)
	savedAddr, savedHTTP, savedToken := serverAddr, httpMode, authToken
	t.Cleanup(func() { serverAddr, httpMode, authToken = savedAddr, savedHTTP, savedToken })
	serverAddr, httpMode, authToken = srv.URL, true, "tok"

	var err error
	out := captureStdout(t, func() { err = deleteBoxOn("alice", "", true) })
	if err != nil {
		t.Fatalf("deleteBox: %v", err)
	}
	if !strings.Contains(out, reply) {
		t.Errorf("output = %q, want the daemon's message", out)
	}
}
