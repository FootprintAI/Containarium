package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The HTTP client must send each call on the route virtual_patch.proto maps.
func TestVirtualPatchHTTPRoutes(t *testing.T) {
	var method, uri string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, uri = r.Method, r.URL.RequestURI()
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	cases := []struct {
		name, method, uri string
		call              func() error
	}{
		{"create", http.MethodPost, "/v1/virtual-patches", func() error {
			_, err := c.CreateVirtualPatch(&pb.CreateVirtualPatchRequest{FindingId: 7, Host: "app.example.com"})
			return err
		}},
		{"list all", http.MethodGet, "/v1/virtual-patches", func() error {
			_, err := c.ListVirtualPatches(&pb.ListVirtualPatchesRequest{})
			return err
		}},
		{"list filtered", http.MethodGet, "/v1/virtual-patches?includeInactive=true&tenant=a+b", func() error {
			_, err := c.ListVirtualPatches(&pb.ListVirtualPatchesRequest{Tenant: "a b", IncludeInactive: true})
			return err
		}},
		{"get", http.MethodGet, "/v1/virtual-patches/p%2F1", func() error {
			_, err := c.GetVirtualPatch(&pb.GetVirtualPatchRequest{Id: "p/1"})
			return err
		}},
		{"delete", http.MethodDelete, "/v1/virtual-patches/p1", func() error {
			_, err := c.DeleteVirtualPatch(&pb.DeleteVirtualPatchRequest{Id: "p1"})
			return err
		}},
	}
	for _, tc := range cases {
		if err := tc.call(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if method != tc.method || uri != tc.uri {
			t.Errorf("%s: %s %s, want %s %s", tc.name, method, uri, tc.method, tc.uri)
		}
		if tc.name == "create" {
			got := &pb.CreateVirtualPatchRequest{}
			if err := protojson.Unmarshal(body, got); err != nil || got.GetFindingId() != 7 || got.GetHost() != "app.example.com" {
				t.Errorf("create body = %s (%v)", body, err)
			}
		}
	}
}
