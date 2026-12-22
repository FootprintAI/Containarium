//go:build !windows

// Package boxwake is the local wake door of a backend host (#4530): a Unix
// socket on which an SSH login asks the daemon to start its own stopped box.
//
// The socket is open to every login on the host, and offers only that. The
// caller is identified by the socket's peer credentials, so there is no box
// name to forge and no token to hold.
package boxwake

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/grpcrecover"
	"github.com/footprintai/containarium/pkg/core/naming"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// SocketPath is where the daemon listens. Its directory is the unit's
// RuntimeDirectory=, because ProtectSystem=strict makes /run read-only.
const SocketPath = "/run/containarium-wake/wake.sock"

// Waker starts a stopped box on behalf of its owner's SSH login. It must
// respect an operator hold. Errors carry a gRPC status whose message is shown
// to the login.
type Waker interface {
	WakeForSSH(ctx context.Context, owner string) (alreadyRunning bool, err error)
}

// Listen serves the wake door at path until stop is called.
func Listen(path string, w Waker) (stop func(), err error) {
	return listen(path, w, func(uid uint32) (string, error) {
		u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if err != nil {
			return "", err
		}
		return u.Username, nil
	}, defaultLimits)
}

func listen(path string, w Waker, loginOf func(uid uint32) (string, error), lim limits) (func(), error) {
	if !peerCredSupported {
		return nil, errors.New("socket peer credentials are not supported on this platform")
	}
	if err := ensureDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Every login may connect: what it can do follows from its uid.
	if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- see above
		_ = l.Close()
		return nil, err
	}
	s := grpc.NewServer(
		grpc.Creds(peerCreds{}),
		grpc.ChainUnaryInterceptor(grpcrecover.Unary()),
		grpc.ConnectionTimeout(5*time.Second),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: lim.idle}),
		grpc.MaxConcurrentStreams(1),
		grpc.MaxRecvMsgSize(4<<10),
	)
	pb.RegisterLocalBoxWakeServiceServer(s, &service{waker: w, loginOf: loginOf})
	limited := &limitListener{UnixListener: l, slots: &connSlots{max: lim.perLogin, open: map[uint32]int{}}}
	go func() { _ = s.Serve(limited) }()
	var once sync.Once
	return func() { once.Do(s.Stop) }, nil
}

// ensureDirectory makes sure no other login can replace the socket.
func ensureDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- every login must reach the socket
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must be owned by the daemon's user and not writable by others", dir)
	}
	return nil
}

// removeStaleSocket removes a socket nobody serves, and nothing else.
func removeStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to replace non-socket %s", path)
	}
	conn, err := net.DialTimeout("unix", path, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("%s is already being served", path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return err
	}
	return os.Remove(path)
}

type service struct {
	pb.UnimplementedLocalBoxWakeServiceServer
	waker   Waker
	loginOf func(uid uint32) (string, error)
	flight  singleflight.Group
}

func (s *service) WakeOwnBox(ctx context.Context, _ *pb.WakeOwnBoxRequest) (*pb.WakeOwnBoxResponse, error) {
	owner, err := s.callerOwner(ctx)
	if err != nil {
		return nil, err
	}
	// Sessions that open together on one stopped box share one start. The
	// start is not tied to the first caller: it may hang up while the others
	// still wait.
	startCtx := context.WithoutCancel(ctx)
	ch := s.flight.DoChan(owner, func() (_ any, err error) {
		defer func() {
			// singleflight re-panics in its own goroutine, past grpcrecover.
			if r := recover(); r != nil {
				log.Printf("[wake] panic while waking box=%q: %v", owner, r)
				err = status.Error(codes.Internal, "the daemon failed to start the box")
			}
		}()
		return s.waker.WakeForSSH(startCtx, owner)
	})
	select {
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		running, _ := res.Val.(bool)
		return &pb.WakeOwnBoxResponse{ContainerName: owner + "-container", AlreadyRunning: running}, nil
	}
}

// callerOwner derives whose box the caller may wake from the uid the kernel
// recorded for the connection.
func (s *service) callerOwner(ctx context.Context) (string, error) {
	denied := status.Error(codes.PermissionDenied, "this login has no box to wake")
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", denied
	}
	cred, ok := p.AuthInfo.(peerAuthInfo)
	if !ok {
		return "", denied
	}
	login, err := s.loginOf(cred.uid)
	if err != nil {
		log.Printf("[wake] refused uid=%d: %v", cred.uid, err)
		return "", denied
	}
	owner := naming.BoxOwnerForLogin(login)
	if owner == "" {
		return "", denied
	}
	return owner, nil
}
