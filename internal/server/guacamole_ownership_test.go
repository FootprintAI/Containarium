package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guacamole"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
)

// GHSA-8pp3-f7rf-hvp2: the stored connection ID is only a hint. A connection is
// removed only when Guacamole says it carries this box's name.
func TestDeregisterGuacamoleConnectionChecksOwnership(t *testing.T) {
	const base = "/api/session/data/postgresql/connections/"
	for _, tc := range []struct {
		name, label string
		want        []string
	}{
		{"own connection", "7", []string{base + "7"}},
		{"another box's connection", "42", nil},
		{"unknown connection", "99", nil},
		{"not a number", "../users/someone", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names := map[string]string{base + "7": "alice-container", base + "42": "bob-container"}
			var deleted []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost:
					_, _ = w.Write([]byte(`{"authToken":"t"}`))
				case http.MethodGet:
					name, ok := names[r.URL.Path]
					if !ok {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_, _ = w.Write([]byte(`{"name":"` + name + `"}`))
				case http.MethodDelete:
					deleted = append(deleted, r.URL.Path)
					w.WriteHeader(http.StatusNoContent)
				}
			}))
			defer srv.Close()

			backend := incustest.NewMockBackend()
			backend.GetContainerFunc = func(name string) (*incus.ContainerInfo, error) {
				return &incus.ContainerInfo{Name: name, State: "Stopped",
					Labels: map[string]string{container.GuacamoleConnectionIDLabelKey: tc.label}}, nil
			}
			s := &ContainerServer{manager: container.NewWithBackend(backend)}
			s.SetGuacamoleClient(guacamole.New(srv.URL), "a", "b")

			s.deregisterGuacamoleConnection("alice")

			if !slices.Equal(deleted, tc.want) {
				t.Errorf("deleted = %v, want %v", deleted, tc.want)
			}
		})
	}
}

func TestGuacamoleConnectionLabelIsAdminOnlyAtCreate(t *testing.T) {
	labels := map[string]string{container.GuacamoleConnectionIDLabelKey: "42"}
	if err := authorizeNetworkTenantLabels(nativeUser(), labels); status.Code(err) != codes.PermissionDenied {
		t.Errorf("tenant: got %v, want PermissionDenied", err)
	}
	if err := authorizeNetworkTenantLabels(nativeAdmin(), labels); err != nil {
		t.Errorf("admin: %v", err)
	}
}
