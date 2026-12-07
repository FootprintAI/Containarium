package client

import (
	"context"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// VirtualPatchService client, both transports (#4105).

// VirtualPatchClient is what `containarium waf patch` dials.
type VirtualPatchClient interface {
	wafpolicy.VirtualPatchAPI
	Close() error
}

// Both transports offer the four methods.
var (
	_ VirtualPatchClient = (*GRPCClient)(nil)
	_ VirtualPatchClient = (*HTTPClient)(nil)
)

// ---------- gRPC ----------

func (c *GRPCClient) virtualPatches() pb.VirtualPatchServiceClient {
	return pb.NewVirtualPatchServiceClient(c.conn)
}

func (c *GRPCClient) CreateVirtualPatch(req *pb.CreateVirtualPatchRequest) (*pb.CreateVirtualPatchResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.virtualPatches().CreateVirtualPatch(ctx, req)
}

func (c *GRPCClient) ListVirtualPatches(req *pb.ListVirtualPatchesRequest) (*pb.ListVirtualPatchesResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.virtualPatches().ListVirtualPatches(ctx, req)
}

func (c *GRPCClient) GetVirtualPatch(req *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.virtualPatches().GetVirtualPatch(ctx, req)
}

func (c *GRPCClient) DeleteVirtualPatch(req *pb.DeleteVirtualPatchRequest) (*pb.DeleteVirtualPatchResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.virtualPatches().DeleteVirtualPatch(ctx, req)
}

// ---------- HTTP ----------

func (c *HTTPClient) CreateVirtualPatch(req *pb.CreateVirtualPatchRequest) (*pb.CreateVirtualPatchResponse, error) {
	body, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.CreateVirtualPatchResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodPost,
		wafpolicy.VirtualPatchesPath, "create virtual patch", body, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *HTTPClient) ListVirtualPatches(req *pb.ListVirtualPatchesRequest) (*pb.ListVirtualPatchesResponse, error) {
	out := &pb.ListVirtualPatchesResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodGet,
		wafpolicy.VirtualPatchListPath(req), "list virtual patches", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *HTTPClient) GetVirtualPatch(req *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error) {
	out := &pb.GetVirtualPatchResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodGet,
		wafpolicy.VirtualPatchPath(req.GetId()), "get virtual patch", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *HTTPClient) DeleteVirtualPatch(req *pb.DeleteVirtualPatchRequest) (*pb.DeleteVirtualPatchResponse, error) {
	out := &pb.DeleteVirtualPatchResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodDelete,
		wafpolicy.VirtualPatchPath(req.GetId()), "delete virtual patch", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}
