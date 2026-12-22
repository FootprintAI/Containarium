package client

import (
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const createFailure = `image pull failed: remote "images" has no image "ubuntu/99.04"`

// #4250: both clients carry why a failed async create failed.
func TestApplyProtoLifecycle_ProvisioningError(t *testing.T) {
	info := &incus.ContainerInfo{}
	applyProtoLifecycle(info, &pb.Container{
		Name: "alice-container", State: pb.ContainerState_CONTAINER_STATE_ERROR, ProvisioningError: createFailure,
	})
	if info.ProvisioningError != createFailure {
		t.Errorf("ProvisioningError = %q, want %q", info.ProvisioningError, createFailure)
	}
}

func TestContainerToIncusInfo_ProvisioningError(t *testing.T) {
	body, err := protojson.Marshal(&pb.GetContainerResponse{Container: &pb.Container{
		Name: "alice-container", State: pb.ContainerState_CONTAINER_STATE_ERROR, ProvisioningError: createFailure,
	}})
	if err != nil {
		t.Fatal(err)
	}
	var resp getContainerResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	info := containerToIncusInfo(resp.Container)
	if info.ProvisioningError != createFailure {
		t.Errorf("ProvisioningError = %q, want %q", info.ProvisioningError, createFailure)
	}
}
