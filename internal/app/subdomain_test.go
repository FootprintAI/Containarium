package app

import (
	"context"
	"testing"

	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestValidateAppSubdomain(t *testing.T) {
	for _, ok := range []string{"a", "my-app", "alice-web", "a1"} {
		if err := ValidateAppSubdomain(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a.b", "*.example.com", "../x", "a/b", "a?b", "a%2fb", "-a", "a-", "UPPER", "console", "api", "a b"} {
		if err := ValidateAppSubdomain(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

type listStore struct {
	AppStore
	apps []*v1.App
}

func (l listStore) List(context.Context, string, v1.AppState) ([]*v1.App, error) { return l.apps, nil }

func TestCheckSubdomainFree(t *testing.T) {
	st := listStore{apps: []*v1.App{{Username: "alice", Name: "web", Subdomain: "alice-web"}}}
	ctx := context.Background()
	if err := checkSubdomainFree(ctx, st, "alice-web", "alice", "web"); err != nil {
		t.Errorf("same app may keep its subdomain: %v", err)
	}
	if err := checkSubdomainFree(ctx, st, "alice-web", "bob", "web"); err == nil {
		t.Error("another user must not take an existing subdomain")
	}
	if err := checkSubdomainFree(ctx, st, "alice-web", "alice", "other"); err == nil {
		t.Error("another app must not take an existing subdomain")
	}
	if err := checkSubdomainFree(ctx, st, "fresh", "bob", "web"); err != nil {
		t.Errorf("free subdomain rejected: %v", err)
	}
}

func TestRemoveRouteRejectsPathChanging(t *testing.T) {
	p := NewProxyManager("http://127.0.0.1:1", "")
	for _, bad := range []string{"a/b", "a?x", "../x", "a%2fb"} {
		if err := p.RemoveRoute(bad); err == nil {
			t.Errorf("RemoveRoute(%q) should fail before any request", bad)
		}
	}
}
