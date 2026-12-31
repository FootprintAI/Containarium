package server

import (
	"log"
	"os"
	"runtime"

	"github.com/footprintai/containarium/internal/hostharden"
)

// applyTenantLoopbackDefault applies the default-on tenant loopback and
// metadata block. It is best-effort: a failure is logged, never fatal. A
// daemon that is not root on Linux has no tenant accounts to manage.
func applyTenantLoopbackDefault() {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return
	}
	bin, err := os.Executable()
	if err != nil {
		log.Printf("[tenant-block] WARNING: not applied: resolve this binary's path: %v", err)
		return
	}
	res, err := hostharden.ApplyTenantLoopbackDefault(bin)
	if res.OptedOut {
		log.Printf("[tenant-block] disabled on this host (%s)", hostharden.TenantLoopbackOptOutPath)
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
