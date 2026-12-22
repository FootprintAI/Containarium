package boxwake

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Wake asks the daemon listening at path to start the calling login's box. It
// fails at once when nothing is listening.
func Wake(ctx context.Context, path string) (*pb.WakeOwnBoxResponse, error) {
	// The kernel authenticates the caller; nothing leaves the host.
	conn, err := grpc.NewClient("unix://"+path, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return pb.NewLocalBoxWakeServiceClient(conn).WakeOwnBox(ctx, &pb.WakeOwnBoxRequest{})
}

// Explain turns a Wake error into the sentence an SSH user sees.
func Explain(err error) string {
	st := status.Convert(err)
	switch st.Code() {
	case codes.Unavailable, codes.Unimplemented:
		return "the Containarium daemon on this host is not answering, so it cannot start your box; try again in a minute, then ask the operator"
	case codes.DeadlineExceeded:
		return "the Containarium daemon did not finish starting your box in time; try again in a minute"
	default:
		return st.Message()
	}
}
