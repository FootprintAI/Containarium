package server

// What the network-policy enforcer knows of the in-host WAF steering (#4084).
// Apart from waf_steer.go because the enforcer is part of builds that the WAF
// service is not.

import (
	"context"

	"github.com/footprintai/containarium/internal/netbpf"
)

// wafBox is one tenant box as the enforcer knows it from the host side.
type wafBox struct {
	Name     string
	Tenant   string
	TenantID uint32
	// Addr is the host-known address tagged in ip_tenant; HasAddr says there
	// is one.
	Addr    [4]byte
	HasAddr bool
	Running bool
	// Ifindex and Veth are the box's host veth; MAC its configured address.
	Ifindex int
	Veth    string
	MAC     string
}

// wafSteerKernel is what the steerer needs of the BPF loader.
type wafSteerKernel interface {
	SupportsWAFSteering() bool
	WAFHeartbeatError() error
	EnableWAFSteering() error
	SetWAFSteer(netbpf.WAFSteerEntry) error
	DeleteWAFSteer(netbpf.WAFSteerKey) error
	SetWAFSender(ifindex int, s netbpf.WAFSender) error
	DeleteWAFSender(ifindex int) error
	LastWAFHeartbeat() (uint64, error)
}

var _ wafSteerKernel = (*netbpf.Loader)(nil)

// wafSteering is the part of the reconcile pass that steers to the WAF.
type wafSteering interface {
	attach(wafSteerKernel)
	Reconcile(ctx context.Context, boxes []wafBox)
	// Withdraw is the pass that has no box list.
	Withdraw(ctx context.Context, cause error)
	detach()
	close(ctx context.Context)
	// steering: this run has flagged destinations, so a stop leaves the
	// programs attached. handoverReady: this run's programs may replace an
	// earlier daemon's (#4099).
	steering() bool
	handoverReady() bool
}
