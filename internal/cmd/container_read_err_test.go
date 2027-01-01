package cmd

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/client"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestLabelAndInfo_DoNotReportServerErrorsAsNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/containers/unavailable":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"peer backend unavailable"}`))
		case "/v1/containers/missing":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"container missing-container not found"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	origHTTP := httpMode
	origServer := serverAddr
	origToken := authToken
	httpMode = true
	serverAddr = srv.URL
	authToken = "test-token"
	t.Cleanup(func() {
		httpMode = origHTTP
		serverAddr = origServer
		authToken = origToken
	})

	t.Run("label list 503 is not reported as not found", func(t *testing.T) {
		_, err := getLabelsRemoteHTTP("unavailable")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("503 read error misreported as not found: %v", err)
		}
	})

	t.Run("label set 503 is not reported as not found", func(t *testing.T) {
		err := setLabelsRemoteHTTP("unavailable", map[string]string{"env": "dev"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("503 read error misreported as not found: %v", err)
		}
	})

	t.Run("label remove 503 is not reported as not found", func(t *testing.T) {
		err := removeLabelsRemoteHTTP("unavailable", []string{"env"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("503 read error misreported as not found: %v", err)
		}
	})

	t.Run("info 503 is not reported as not found", func(t *testing.T) {
		err := showContainerInfo("unavailable")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("503 read error misreported as not found: %v", err)
		}
	})

	t.Run("label list 404 still reports not found", func(t *testing.T) {
		_, err := getLabelsRemoteHTTP("missing")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "not found") {
			t.Fatalf("404 read error should report not found, got: %v", err)
		}
	})
}

func TestFormatContainerReadErr(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		missing bool
	}{
		{"grpc missing", status.Error(codes.NotFound, "missing"), true},
		{"grpc unavailable", status.Error(codes.Unavailable, "backend not found"), false},
		{"grpc unauthenticated", status.Error(codes.Unauthenticated, "token does not exist"), false},
		{"grpc unknown", fmt.Errorf("failed to get container: %w", status.Error(codes.Unknown, "Instance not found")), false},
		{"http missing", &client.StatusError{Status: http.StatusNotFound, Message: "missing"}, true},
		{"http failure", &client.StatusError{Status: http.StatusInternalServerError, Message: "Instance not found"}, false},
		{"incus missing", fmt.Errorf("lookup: %w", api.StatusErrorf(http.StatusNotFound, "missing")), true},
		{"incus failure", api.StatusErrorf(http.StatusForbidden, "permission not found"), false},
		{"uncoded", errors.New("Instance not found"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := formatContainerReadErr("alice", tc.err)
			want := `cannot read container "alice": `
			if tc.missing {
				want = `container "alice" not found: `
			}
			if !strings.HasPrefix(got.Error(), want) || !errors.Is(got, tc.err) {
				t.Fatalf("got %v, want prefix %q and original cause %v", got, want, tc.err)
			}
		})
	}
}

func TestInfoReadErrorOverGRPC(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterContainerServiceServer(srv, &readDaemon{code: codes.Unavailable})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	addr, useHTTP, plain := serverAddr, httpMode, insecure
	t.Cleanup(func() { serverAddr, httpMode, insecure = addr, useHTTP, plain })
	serverAddr, httpMode, insecure = lis.Addr().String(), false, true
	err = showContainerInfo("alice")
	if status.Code(err) != codes.Unavailable || !strings.HasPrefix(err.Error(), `cannot read container "alice": `) {
		t.Fatalf("info should preserve Unavailable, got %v", err)
	}
}
