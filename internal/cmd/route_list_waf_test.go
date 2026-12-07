package cmd

import (
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// route list says which routes the ingress WAF does not inspect (#4053).
func TestRouteWAFColumn(t *testing.T) {
	want := map[pb.IngressWafStatus]string{
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNSPECIFIED:                 "unknown",
		pb.IngressWafStatus_INGRESS_WAF_STATUS_ATTACHED:                    "attached",
		pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED:               "off",
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_GRPC:            "NONE (gRPC)",
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_TLS_PASSTHROUGH: "NONE (passthrough)",
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_NOT_ATTACHED:    "NONE (no handler)",
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_EXEMPT:          "NONE (exempt)",
		pb.IngressWafStatus_INGRESS_WAF_STATUS_REFUSED:                     "REFUSED (503)",
	}
	if len(want) != len(pb.IngressWafStatus_name) {
		t.Fatalf("covered %d of %d statuses", len(want), len(pb.IngressWafStatus_name))
	}
	for status, label := range want {
		if got := routeWAFColumn(status); got != label {
			t.Errorf("%s: column = %q, want %q", status, got, label)
		}
	}
}
