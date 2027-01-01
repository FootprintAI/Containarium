package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/gateway"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
)

// localMiss is this daemon's own error for a box that is on a peer. It must not
// be what the caller reads once the peer was asked.
const localMiss = "no such box on this daemon"

// startStopFront is a daemon without alice's box and one peer, "peer-1", that
// lists it and answers a forwarded start or stop with answer. stamped reports
// whether the daemon recorded the box as just started.
func startStopFront(t *testing.T, answer http.HandlerFunc) (s *ContainerServer, stamped *bool) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/containers":
			_, _ = w.Write([]byte(`{"containers":[{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"}]}`))
		case "POST /v1/containers/alice/start", "POST /v1/containers/alice/stop":
			answer(w, r)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	stamped = new(bool)
	mock := incustest.NewMockBackend()
	miss := errors.New(localMiss)
	mock.StartContainerFunc = func(string) error { return miss }
	mock.StopContainerFunc = func(string, bool) error { return miss }
	mock.SetConfigFunc = func(_, key, _ string) error {
		if key == incus.LastStartedAtKey {
			*stamped = true
		}
		return nil
	}

	pool := NewPeerPool("local", "", nil, "")
	peer := peerClientFor(srv)
	peer.ID = "peer-1"
	peer.Healthy = true
	pool.peers["peer-1"] = peer
	return &ContainerServer{manager: container.NewWithBackend(mock), peerPool: pool}, stamped
}

// daemonError answers as a real daemon's REST gateway does.
func daemonError(err error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		gateway.ErrorHandler(r.Context(), runtime.NewServeMux(), &runtime.JSONPb{}, w, r, err)
	}
}

func plainStatus(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}
}

// startStopCalls are the two calls that forward to the peer with the box.
var startStopCalls = []struct {
	name string
	call func(context.Context, *ContainerServer) error
}{
	{"start", func(ctx context.Context, s *ContainerServer) error {
		_, err := s.StartContainer(ctx, &pb.StartContainerRequest{Username: "alice"})
		return err
	}},
	{"stop", func(ctx context.Context, s *ContainerServer) error {
		_, err := s.StopContainer(ctx, &pb.StopContainerRequest{Username: "alice"})
		return err
	}},
}

// A peer that refuses or fails a forwarded start or stop is an error for the
// caller, with the peer's own code and reason (#4909).
func TestForwardedStartStop_PeerFailureIsAnError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer http.HandlerFunc
		want   codes.Code
		text   string // in the message, "" for none
	}{
		{"refused by the daemon", daemonError(status.Error(codes.FailedPrecondition, "box is held")), codes.FailedPrecondition, "box is held"},
		{"denied by the daemon", daemonError(status.Error(codes.PermissionDenied, "held by the operator")), codes.PermissionDenied, "held by the operator"},
		{"failed in the daemon", daemonError(status.Error(codes.Internal, "pool is full")), codes.Internal, "pool is full"},
		{"gone from the daemon", daemonError(status.Error(codes.NotFound, "no box alice")), codes.NotFound, "no box alice"},
		{"a plain 403", plainStatus(http.StatusForbidden, "denied"), codes.PermissionDenied, "403"},
		{"a proxy's 502", plainStatus(http.StatusBadGateway, "<html>bad gateway</html>"), codes.Unavailable, "502"},
		{"a plain 500", plainStatus(http.StatusInternalServerError, ""), codes.Internal, "500"},
		{"no answer", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, codes.Unavailable, ""},
	} {
		for _, op := range startStopCalls {
			t.Run(op.name+"/"+tc.name, func(t *testing.T) {
				s, stamped := startStopFront(t, tc.answer)
				err := op.call(testCtx(), s)
				if status.Code(err) != tc.want {
					t.Fatalf("err = %v (code %v), want code %v", err, status.Code(err), tc.want)
				}
				if msg := err.Error(); !strings.Contains(msg, "peer-1") || !strings.Contains(msg, tc.text) {
					t.Errorf("message %q does not name peer-1 and the reason %q", msg, tc.text)
				}
				if msg := err.Error(); strings.Contains(msg, localMiss) || strings.Contains(msg, "<html>") {
					t.Errorf("message %q quotes this daemon's own miss or a proxy's page", msg)
				}
				if *stamped {
					t.Error("the box was recorded as just started")
				}
			})
		}
	}
}

func TestForwardedStartStop_Success(t *testing.T) {
	for _, op := range startStopCalls {
		t.Run(op.name, func(t *testing.T) {
			s, stamped := startStopFront(t, plainStatus(http.StatusOK, `{}`))
			if err := op.call(testCtx(), s); err != nil {
				t.Fatalf("err = %v, want none", err)
			}
			if want := op.name == "start"; *stamped != want {
				t.Errorf("recorded as just started: %v, want %v", *stamped, want)
			}
		})
	}
}
