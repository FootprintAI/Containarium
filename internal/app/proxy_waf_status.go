package app

import (
	"log"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// AnnotateIngressWAF sets ingress_waf on each listed route. ATTACHED is read from
// the live edge config, never inferred from the host's settings.
func (p *ProxyManager) AnnotateIngressWAF(routes []*pb.ProxyRoute) {
	if !p.WAFEnabled() {
		for _, r := range routes {
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED
		}
		return
	}

	// hasWAF by domain; a domain absent from it is not being served.
	hasWAF := make(map[string]bool)
	live, err := p.ListRoutes()
	if err != nil {
		log.Printf("[ProxyManager] cannot read live routes for the WAF status: %v", err)
	}
	for _, r := range live {
		hasWAF[r.FullDomain] = r.WAFFingerprint != ""
	}

	for _, r := range routes {
		switch r.Protocol {
		case pb.RouteProtocol_ROUTE_PROTOCOL_GRPC:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_GRPC
		case pb.RouteProtocol_ROUTE_PROTOCOL_TLS_PASSTHROUGH:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_TLS_PASSTHROUGH
		default:
			attached, served := hasWAF[r.FullDomain]
			switch {
			case !r.Active || !served:
				r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNSPECIFIED
			case attached:
				r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_ATTACHED
			default:
				r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_NOT_ATTACHED
			}
		}
	}
}
