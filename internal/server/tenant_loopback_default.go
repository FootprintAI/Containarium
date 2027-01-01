//go:build !containarium_client

package server

import (
	"log"
	"os"
	"runtime"

	"github.com/footprintai/containarium/internal/hostharden"
	"github.com/footprintai/containarium/pkg/core/box"
)

// tenantBlockStart is what the startup decision reads and calls, so tests can
// run it without root and without touching the host's firewall.
type tenantBlockStart struct {
	goos       string
	euid       int
	executable func() (string, error)
	apply      func(bin string) (hostharden.DefaultBlockResult, error)
}

func hostTenantBlockStart() tenantBlockStart {
	return tenantBlockStart{
		goos:       runtime.GOOS,
		euid:       os.Geteuid(),
		executable: os.Executable,
		apply:      hostharden.ApplyTenantLoopbackDefault,
	}
}

// startTenantLoopbackDefault applies the default-on tenant loopback and
// metadata block in the background. It does nothing on the Kubernetes backend,
// which has no host accounts for tenants, or when the daemon is not root on
// Linux. The returned channel closes when the work is finished.
func (ds *DualServer) startTenantLoopbackDefault(h tenantBlockStart) <-chan struct{} {
	done := make(chan struct{})
	if h.goos != "linux" || h.euid != 0 ||
		ds.containerServer == nil || ds.containerServer.boxes().Kind() == box.KindK8s {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		h.applyAndLog()
	}()
	return done
}

// applyAndLog is best-effort: a failure is logged, never fatal.
func (h tenantBlockStart) applyAndLog() {
	bin, err := h.executable()
	if err != nil {
		log.Printf("[tenant-block] WARNING: not applied: resolve this binary's path: %v", err)
		return
	}
	res, err := h.apply(bin)
	if res.OptedOut {
		if err != nil {
			log.Printf("[tenant-block] WARNING: this host has opted out (%s), but removing the block failed: %v", hostharden.TenantLoopbackOptOutPath, err)
			return
		}
		log.Printf("[tenant-block] not applied: this host has opted out (%s). Rules that were in place before that file was created stay until `hostharden block-tenant-loopback --disable` or a reboot", hostharden.TenantLoopbackOptOutPath)
		return
	}
	for _, d := range res.Details {
		switch d.Kind {
		case hostharden.DetailWarning:
			log.Printf("[tenant-block] WARNING: %s", d.Text)
		case hostharden.DetailNote:
			// Includes what the rules do not cover, e.g. IPv6 off on lo.
			log.Printf("[tenant-block] note: %s", d.Text)
		}
	}
	if err != nil {
		log.Printf("[tenant-block] WARNING: tenant accounts may still reach the host's loopback or metadata address: %v", err)
		return
	}
	log.Printf("[tenant-block] applied: new tenant connections to the host's loopback and metadata address are rejected, except where a note above says otherwise")
}
