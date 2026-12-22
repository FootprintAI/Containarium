package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/gateway"
)

// A peer's reply is the daemon's own gateway error body: "code" is the HTTP
// status and the gRPC code is only in "error". The peer path must give back the
// gRPC code, whatever the HTTP status it travelled under (#4481).
func TestPeerBoxHookError_ReadsTheDaemonsRealErrorBody(t *testing.T) {
	for _, want := range []codes.Code{
		codes.FailedPrecondition, // box not running, hook not replaceable, downgrade
		codes.DataLoss,           // digest mismatch
		codes.Aborted,            // another refresh is running
		codes.Unimplemented,      // a daemon that cannot refresh
		codes.PermissionDenied,
		codes.NotFound,
		codes.Unavailable,
		codes.InvalidArgument,
	} {
		t.Run(want.String(), func(t *testing.T) {
			rec := httptest.NewRecorder()
			gateway.ErrorHandler(context.Background(), runtime.NewServeMux(), &runtime.JSONPb{}, rec,
				httptest.NewRequest(http.MethodPost, "/v1/x", nil), status.Error(want, "the peer's own words"))

			for name, build := range map[string]func(string, int, []byte) error{
				"read":    peerBoxHookError,
				"refresh": peerBoxHookRefreshError,
			} {
				got := status.Code(build("peer-1", rec.Code, rec.Body.Bytes()))
				if got != want {
					t.Errorf("%s: code = %v (HTTP %d, body %s), want %v", name, got, rec.Code, rec.Body.String(), want)
				}
			}
		})
	}
}

// A peer that predates the route answers from the mux's own 404, which is not a
// NOT_FOUND the RPC returned.
func TestPeerBoxHookError_AnOldPeerIsUnimplemented(t *testing.T) {
	rec := httptest.NewRecorder()
	gateway.ErrorHandler(context.Background(), runtime.NewServeMux(), &runtime.JSONPb{}, rec,
		httptest.NewRequest(http.MethodPost, "/v1/x", nil), status.Error(codes.NotFound, http.StatusText(http.StatusNotFound)))
	if got := status.Code(peerBoxHookError("peer-1", rec.Code, rec.Body.Bytes())); got != codes.Unimplemented {
		t.Errorf("code = %v, want Unimplemented", got)
	}
}

// Anything that is not the daemon's shape is a transport problem, never a
// made-up gRPC code.
func TestPeerBoxHookError_ForeignBodiesAreUnavailable(t *testing.T) {
	for name, tc := range map[string]struct {
		http int
		body string
	}{
		"proxy page":            {502, `<html>bad gateway</html>`},
		"http status as code":   {400, `{"code":400,"message":"x"}`},
		"unknown code name":     {500, `{"error":"rpc error: code = Bogus desc = x","code":500}`},
		"empty":                 {500, ``},
		"ok code in the string": {500, `{"error":"rpc error: code = OK desc = x","code":500}`},
	} {
		t.Run(name, func(t *testing.T) {
			if got := status.Code(peerBoxHookError("peer-1", tc.http, []byte(tc.body))); got != codes.Unavailable {
				t.Errorf("code = %v, want Unavailable", got)
			}
		})
	}
}
