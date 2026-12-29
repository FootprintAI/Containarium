package cmd

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"github.com/footprintai/containarium/internal/credentials"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestWhoamiVerify_PrintsDaemonAnswer(t *testing.T) {
	tests := []struct {
		name  string
		token string // --token / CONTAINARIUM_TOKEN; empty uses the stored one
		body  string
		want  []string
	}{
		{
			name: "stored session, scoped",
			body: `{"username":"alice","roles":["user","admin"],"scopes":["containers:read"],"scopesRestricted":true,"expiresAt":"2030-01-02T03:04:05Z","runBound":true}`,
			want: []string{"Username:    alice", "Roles:       user, admin", "Scopes:      containers:read", "Expires at:  2030-01-02T03:04:05Z", "Run bound:   yes"},
		},
		{
			name:  "explicit token, unscoped",
			token: "flag-token",
			body:  `{"username":"bob","roles":[],"scopes":[],"scopesRestricted":false,"expiresAt":null,"runBound":false}`,
			want:  []string{"Username:    bob", "Roles:       -", "Scopes:      unrestricted", "Expires at:  -", "Run bound:   no"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantBearer := "Bearer stored-token"
			if tt.token != "" {
				wantBearer = "Bearer " + tt.token
			}
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/whoami" || r.Header.Get("Authorization") != wantBearer {
					http.Error(w, `{"error":"invalid token","code":401}`, http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(ts.Close)
			home := withTempHome(t)
			_ = seedCreds(t, home, ts.URL, map[string]credentials.ServerCreds{ts.URL: {Token: "stored-token"}})

			out, err := runWhoamiVerifyForTest(t, tt.token)
			if err != nil {
				t.Fatalf("whoami --verify: %v", err)
			}
			for _, want := range append(tt.want, "Server:      "+ts.URL) {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, "-token") {
				t.Errorf("output prints the token:\n%s", out)
			}
		})
	}
}

// A token the daemon refuses is a non-zero exit, even though the local
// credentials file still looks fine.
func TestWhoamiVerify_RefusedTokenErrors(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"invalid token","code":401}`, http.StatusUnauthorized)
	}))
	t.Cleanup(ts.Close)
	home := withTempHome(t)
	_ = seedCreds(t, home, ts.URL, map[string]credentials.ServerCreds{ts.URL: {Token: "stale"}})

	out, err := runWhoamiVerifyForTest(t, "")
	if err == nil || !strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("err = %v (out %q), want the daemon's invalid token", err, out)
	}
}

type certIdentityServer struct {
	pb.UnimplementedIdentityServiceServer
}

func (certIdentityServer) WhoAmI(context.Context, *pb.WhoAmIRequest) (*pb.WhoAmIResponse, error) {
	return &pb.WhoAmIResponse{Username: "CERT-IDENTITY"}, nil
}

// A stored token that could not be read is an error, never a silent switch to
// the client certificate. Having no stored token still falls back to gRPC.
func TestWhoamiVerify_CredentialsLoadBeforeGRPCFallback(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	pb.RegisterIdentityServiceServer(srv, certIdentityServer{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	server := lis.Addr().String()

	tests := []struct {
		name    string
		file    string // credentials file contents; empty means no file
		wantErr string
	}{
		{name: "malformed credentials file", file: "{not json", wantErr: "parse"},
		{name: "no credentials file"},
		{name: "no token stored for the server", file: `{"servers":{}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := withTempHome(t)
			if tt.file != "" {
				path := filepath.Join(home, credentials.DefaultRelPath)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tt.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			prevInsecure := insecure
			t.Cleanup(func() { insecure = prevInsecure })
			insecure = true
			whoamiServerFlag = server

			out, err := runWhoamiVerifyForTest(t, "")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v (out %q), want a %q error", err, out, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("whoami --verify: %v", err)
			}
			if !strings.Contains(out, "Username:    CERT-IDENTITY") {
				t.Errorf("output missing the certificate identity:\n%s", out)
			}
		})
	}
}

func runWhoamiVerifyForTest(t *testing.T, token string) (string, error) {
	t.Helper()
	prevServer, prevToken, prevHTTP, prevWhoami, prevVerify := serverAddr, authToken, httpMode, whoamiServerFlag, whoamiVerify
	t.Cleanup(func() {
		serverAddr, authToken, httpMode, whoamiServerFlag, whoamiVerify = prevServer, prevToken, prevHTTP, prevWhoami, prevVerify
	})
	serverAddr, authToken, httpMode, whoamiVerify = "", token, false, true
	var out bytes.Buffer
	whoamiCmd.SetOut(&out)
	err := runWhoami(whoamiCmd, nil)
	return out.String(), err
}
