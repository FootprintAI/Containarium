package netbpf

import "encoding/binary"

// PlatformTenantID is the reserved ip_tenant id of the platform's own core
// services (#2082). Tenant ids are handed out from 1 upward and never reach it.
// Mirrors PLATFORM_TENANT_ID in netpolicy.bpf.c.
const PlatformTenantID uint32 = 0xFFFFFFFF

const mapCorePorts = "core_ports"

// CorePortEntry is one port of a platform-tagged address that boxes may reach.
type CorePortEntry struct {
	Addr  [4]byte // network byte order
	Port  uint16  // host byte order
	Proto uint8   // IP protocol number
}

// corePortKeyBytes is the kernel layout of struct core_port_key: the address
// bytes as they are on the wire, the port in the host's (little-endian) order,
// the protocol and one zero pad byte.
func corePortKeyBytes(e CorePortEntry) [8]byte {
	k := [8]byte{e.Addr[0], e.Addr[1], e.Addr[2], e.Addr[3], 0, 0, e.Proto, 0}
	binary.LittleEndian.PutUint16(k[4:6], e.Port)
	return k
}
