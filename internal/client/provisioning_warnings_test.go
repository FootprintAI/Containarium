package client

import (
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const stepWarning = `stack "docker" post-install step 1 of 1 failed (usermod -aG docker alice): exit status 6`

// #4200: the gRPC get and list converters carry the box's stored warnings.
func TestApplyProtoLifecycle_ProvisioningWarnings(t *testing.T) {
	info := &incus.ContainerInfo{}
	applyProtoLifecycle(info, &pb.Container{Name: "alice-container", ProvisioningWarnings: []string{stepWarning}})
	if len(info.ProvisioningWarnings) != 1 || info.ProvisioningWarnings[0] != stepWarning {
		t.Errorf("ProvisioningWarnings = %q, want [%q]", info.ProvisioningWarnings, stepWarning)
	}
	if len(info.Warnings) != 0 {
		t.Errorf("Warnings = %q; that field is the create response's", info.Warnings)
	}
}

// The HTTP client reads the gateway's JSON for the same field.
func TestContainerToIncusInfo_ProvisioningWarnings(t *testing.T) {
	body, err := protojson.Marshal(&pb.GetContainerResponse{Container: &pb.Container{
		Name:                 "alice-container",
		ProvisioningWarnings: []string{stepWarning},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var resp getContainerResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	info := containerToIncusInfo(resp.Container)
	if len(info.ProvisioningWarnings) != 1 || info.ProvisioningWarnings[0] != stepWarning {
		t.Errorf("ProvisioningWarnings = %q, want [%q]", info.ProvisioningWarnings, stepWarning)
	}
}
