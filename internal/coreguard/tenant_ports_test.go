package coreguard

import (
	"reflect"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// The eBPF layer admits exactly the ports the ACL table opens to the tenant
// bridge (#2082): the two layers read one table.
func TestTenantPorts(t *testing.T) {
	want := map[incus.Role][]uint16{
		incus.RoleCaddy:         {80, 443},
		incus.RoleOTelCollector: {4317, 4318},
	}
	for role := range table {
		if got := TenantPorts(role); !reflect.DeepEqual(got, want[role]) {
			t.Errorf("TenantPorts(%s) = %v, want %v", role, got, want[role])
		}
	}
	if got := TenantPorts(incus.Role("core-unknown")); got != nil {
		t.Errorf("unknown role opens %v, want nothing", got)
	}
}
