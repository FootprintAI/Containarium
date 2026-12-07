package app

import (
	"log"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// AnnotateIngressWAF sets ingress_waf on each listed route. ATTACHED and
// REFUSED are read from the live edge config, never inferred from policy.
func (p *ProxyManager) AnnotateIngressWAF(routes []*pb.ProxyRoute) {
	snap, snapErr := p.wafSnapshot()
	if p.wafSource == nil {
		for _, r := range routes {
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED
		}
		return
	}

	// by domain; a domain absent from it is not being served.
	served := make(map[string]Route)
	live, err := p.ListRoutes()
	if err != nil {
		log.Printf("[ProxyManager] cannot read live routes for the WAF status: %v", err)
	}
	for _, r := range live {
		served[r.FullDomain] = r
	}

	for _, r := range routes {
		l, isServed := served[r.FullDomain]
		var rw RouteWAF
		if snapErr == nil {
			rw = snap.RouteWAF(r.FullDomain, r.ContainerIp)
		}
		switch {
		case r.Protocol != pb.RouteProtocol_ROUTE_PROTOCOL_TLS_PASSTHROUGH && isServed && l.Refused:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_REFUSED
		case r.Protocol != pb.RouteProtocol_ROUTE_PROTOCOL_TLS_PASSTHROUGH && isServed && l.WAFFingerprint != "":
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_ATTACHED
		case snapErr != nil:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNSPECIFIED
		case rw.Policy == nil:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED
		case r.Protocol == pb.RouteProtocol_ROUTE_PROTOCOL_TLS_PASSTHROUGH:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_TLS_PASSTHROUGH
		case rw.Policy.Exempt:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_EXEMPT
		case r.Protocol == pb.RouteProtocol_ROUTE_PROTOCOL_GRPC:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_GRPC
		case !r.Active || !isServed:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNSPECIFIED
		default:
			r.IngressWaf = pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_NOT_ATTACHED
		}
	}
}
