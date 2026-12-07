package wafpolicy

import (
	"net/url"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// VirtualPatchesPath is the REST path of the virtual patch collection, per
// virtual_patch.proto.
const VirtualPatchesPath = "/v1/virtual-patches"

// VirtualPatchPath is the REST path of one virtual patch.
func VirtualPatchPath(id string) string { return VirtualPatchesPath + "/" + url.PathEscape(id) }

// VirtualPatchListPath is the collection path with the request's filters.
func VirtualPatchListPath(req *pb.ListVirtualPatchesRequest) string {
	q := url.Values{}
	if t := req.GetTenant(); t != "" {
		q.Set("tenant", t)
	}
	if req.GetIncludeInactive() {
		q.Set("includeInactive", "true")
	}
	if len(q) == 0 {
		return VirtualPatchesPath
	}
	return VirtualPatchesPath + "?" + q.Encode()
}
