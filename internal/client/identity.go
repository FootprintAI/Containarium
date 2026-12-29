package client

import (
	"context"
	"net/http"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// IdentityService client, both transports (#4678).

const identityTimeout = 30 * time.Second

// IdentityAPI is the transport-independent view of the service.
type IdentityAPI interface {
	WhoAmI() (*pb.WhoAmIResponse, error)
	Close() error
}

// WhoAmI asks the daemon who this connection's credential belongs to. Over
// gRPC that is the client certificate, not a bearer token.
func (c *GRPCClient) WhoAmI() (*pb.WhoAmIResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), identityTimeout)
	defer cancel()
	return pb.NewIdentityServiceClient(c.conn).WhoAmI(ctx, &pb.WhoAmIRequest{})
}

// WhoAmI asks the daemon whose the bearer token is.
func (c *HTTPClient) WhoAmI() (*pb.WhoAmIResponse, error) {
	out := &pb.WhoAmIResponse{}
	if err := c.trackerDoTimeout(identityTimeout, http.MethodGet, "/v1/whoami", "whoami", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}
