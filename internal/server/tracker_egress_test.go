package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/tracker"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A tenant-chosen base_url must not make the daemon call a loopback service.
func TestTrackerRefusesInternalBaseURL(t *testing.T) {
	const marker = "INTERNAL-ONLY-MARKER"
	var mu sync.Mutex
	var hits []string
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, marker)
	}))
	defer internal.Close()

	for name, provider := range map[string]pb.TrackerProvider{
		"github": pb.TrackerProvider_TRACKER_PROVIDER_GITHUB,
		"gitlab": pb.TrackerProvider_TRACKER_PROVIDER_GITLAB,
	} {
		t.Run(name, func(t *testing.T) {
			s := withSecretsStore(withTrackerStore(&ContainerServer{}, mustTestTrackerStore(t)), mustTestSecretsStore(t))
			user := fmt.Sprintf("egress-%s-%d", name, time.Now().UnixNano())
			ctx := kmsKeyTestCtx(user, "user", "") // no scopes claim
			mu.Lock()
			hits = nil
			mu.Unlock()
			if _, err := s.SetSecret(ctx, &pb.SetSecretRequest{Username: user, Name: "TOK", Value: "dummy",
				DeliveryMode: pb.SecretDelivery_SECRET_DELIVERY_BROKER_ONLY}); err != nil {
				t.Fatalf("SetSecret: %v", err)
			}
			_, err := s.SetTrackerConnection(ctx, &pb.SetTrackerConnectionRequest{Username: user, Name: "x",
				Provider: provider, Project: "a/b", CredentialSecret: "TOK", BaseUrl: internal.URL + "/private?q="})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("SetTrackerConnection err=%v, want InvalidArgument", err)
			}
			leaked := false
			for _, stored := range []string{internal.URL, internal.URL + "/private?q="} {
				if _, err := s.loadTrackerStore().Set(ctx, tracker.Connection{Username: user, Name: "x",
					Provider: provider, Project: "a/b", CredentialSecret: "TOK", BaseURL: stored}); err != nil {
					t.Fatalf("seed stored connection: %v", err)
				}
				st, err := s.GetTrackerStatus(ctx, &pb.GetTrackerStatusRequest{Username: user, Name: "x"})
				t.Logf("status detail=%q err=%v", st.GetDetail(), err)
				leaked = leaked || strings.Contains(st.GetDetail(), marker)
				_, err = s.GetTrackerIssue(ctx, &pb.GetTrackerIssueRequest{Username: user, Connection: "x", Number: 1})
				t.Logf("get issue err=%v", err)
				leaked = leaked || (err != nil && strings.Contains(err.Error(), marker))
				_, err = s.CreateTrackerIssue(ctx, &pb.CreateTrackerIssueRequest{Username: user, Connection: "x", Title: "t", Body: "b"})
				t.Logf("create issue err=%v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(hits) != 0 || leaked {
				t.Errorf("daemon reached loopback service: leaked=%v requests=%q", leaked, hits)
			}
		})
	}
}
