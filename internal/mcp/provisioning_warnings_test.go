package mcp

import (
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4200: get_container hands an agent the warnings the box kept from its
// create, as `containarium get` shows them.
func TestGetContainerResponse_DecodesProvisioningWarnings(t *testing.T) {
	body, err := protojson.Marshal(&pb.GetContainerResponse{Container: &pb.Container{
		Name:                 "alice-container",
		ProvisioningWarnings: []string{"step 1 failed"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var resp GetContainerResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	if len(resp.Container.ProvisioningWarnings) != 1 || resp.Container.ProvisioningWarnings[0] != "step 1 failed" {
		t.Errorf("ProvisioningWarnings = %q, want [step 1 failed]", resp.Container.ProvisioningWarnings)
	}
}
