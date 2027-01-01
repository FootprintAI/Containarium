package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// DaemonCapBoxHookInfo says this daemon reads a box's agent-box version
// (GetBoxHook, #4336). It describes only the daemon asked: a box on a peer
// that lacks the route answers Unimplemented.
const DaemonCapBoxHookInfo = "box_hook_info"

const (
	// boxHookTimeoutSeconds bounds `agent-box version` inside the box.
	boxHookTimeoutSeconds = 10
	// boxHookForwardTimeout bounds one forwarded read: the peer's probe
	// plus its box lookups.
	boxHookForwardTimeout = 25 * time.Second
)

// GetBoxHook reports which in-box agent-box a policed run would use (#4336).
// The answer is a diagnostic: the box's root user controls the binary, so
// nothing may grant or relax anything because of it. A stopped box is refused,
// never started.
func (s *ContainerServer) GetBoxHook(ctx context.Context, req *pb.GetBoxHookRequest) (*pb.GetBoxHookResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	username := req.GetUsername()
	if err := validateBoxRunOwner(username); err != nil {
		return nil, err
	}
	if err := auth.AuthorizeTenant(ctx, username); err != nil {
		return nil, err
	}
	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: username})
	if err != nil || info == nil {
		return s.boxHookFromPeer(ctx, username)
	}
	if info.State != pb.ContainerState_CONTAINER_STATE_RUNNING {
		return nil, status.Errorf(codes.FailedPrecondition, "box %q is not running; it was not started", username)
	}
	exec := s.boxRunExecFn()
	if exec == nil {
		return nil, status.Error(codes.Unavailable, "no container backend to run the probe")
	}
	return readBoxHook(exec, username)
}

// readBoxHook probes a running local box. Box output and errors are never
// quoted back.
func readBoxHook(exec boxScriptFunc, username string) (*pb.GetBoxHookResponse, error) {
	boxName := username + "-container"
	failed := status.Errorf(codes.Unavailable, "could not read the agent-box of box %q", username)
	home, err := exec(boxName, "getent passwd "+shellSingleQuote(username)+" | cut -d: -f6")
	if err != nil {
		return nil, failed
	}
	// The same install paths, in the same order, as a policed run's setup.
	candidates := []string{"/usr/local/bin/agent-box"}
	if home = strings.TrimSpace(home); validHomePath(home) {
		candidates = append(candidates, home+"/.local/bin/agent-box")
	}
	out, err := exec(boxName, boxHookProbeScript(candidates, "0", boxHookTimeoutSeconds))
	if err != nil {
		return nil, failed
	}
	resp, err := parseBoxHookProbe(out)
	if err != nil {
		return nil, failed
	}
	return resp, nil
}

// boxHookProbeScript prints one line: `present <version> <sha256>`,
// `unreadable <sha256>`, `untrusted` or `not_installed`. The file is chosen by
// the trust rule a policed run uses. It is then opened once, and that open file
// is what gets re-checked, hashed and run: a candidate in the owner's home sits
// in a directory the owner can write, so a path could be swapped in between.
func boxHookProbeScript(candidates []string, uid string, timeoutSeconds int) string {
	quoted := make([]string, len(candidates))
	for i, c := range candidates {
		quoted[i] = shellSingleQuote(c)
	}
	return `found=
for c in ` + strings.Join(quoted, " ") + `; do
  [ -f "$c" ] && [ -x "$c" ] && found=1
done
[ -n "$found" ] || { echo not_installed; exit 0; }
srcpath=$(exec 2>/dev/null
` + boxRunTrustedSourceScript(candidates, shellSingleQuote(uid+" "), "agent-box", "is not trusted", "none is trusted") + `
printf '%s' "$srcpath") || { echo untrusted; exit 0; }
# Reopened here, by path, deliberately: this probe is read-only and
# re-verifies trust on its own freshly opened fd below before trusting
# anything it reads through it, so a swap in between buys an attacker
# nothing — the reopened file either is root-owned 0755 (and the attacker
# cannot make their own file that), or the probe reports it untrusted.
exec 3<"$srcpath" || exit 1
f=/proc/self/fd/3
case "$(stat -L -c '%u %A' "$f")" in
  ` + shellSingleQuote(uid+" ") + `?????-??-?) ;;
  *) echo untrusted; exit 0 ;;
esac
sum=$(sha256sum "$f") || exit 1
sum=${sum%% *}
v=$(timeout -k 1 ` + fmt.Sprint(timeoutSeconds) + ` "$f" version </dev/null 2>&1 | head -c 4096 | sed -n 's/` + agentBoxVersionSed + `/\1.\2.\3/p' | head -n 1)
if [ -n "$v" ]; then echo "present $v $sum"; else echo "unreadable $sum"; fi`
}

var (
	boxHookVersionRe = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)
	boxHookSHARe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// parseBoxHookProbe accepts exactly the lines boxHookProbeScript prints.
func parseBoxHookProbe(out string) (*pb.GetBoxHookResponse, error) {
	f := strings.Split(strings.TrimSuffix(out, "\n"), " ")
	switch {
	case len(f) == 3 && f[0] == "present" && boxHookVersionRe.MatchString(f[1]) && boxHookSHARe.MatchString(f[2]):
		return &pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT, Version: f[1], Sha256: f[2]}, nil
	case len(f) == 2 && f[0] == "unreadable" && boxHookSHARe.MatchString(f[1]):
		return &pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_UNREADABLE, Sha256: f[1]}, nil
	case len(f) == 1 && f[0] == "untrusted":
		return &pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_UNTRUSTED}, nil
	case len(f) == 1 && f[0] == "not_installed":
		return &pb.GetBoxHookResponse{Status: pb.BoxHookStatus_BOX_HOOK_STATUS_NOT_INSTALLED}, nil
	}
	return nil, errors.New("unexpected probe output")
}

// boxHookFromPeer forwards the read to the backend that holds the box, as
// start, stop and resize do. A peer's request is not sent on (#4869).
func (s *ContainerServer) boxHookFromPeer(ctx context.Context, username string) (*pb.GetBoxHookResponse, error) {
	notFound := status.Errorf(codes.NotFound, "box %q not found", username)
	if s.peerPool == nil || isPeerFetch(ctx) {
		return nil, notFound
	}
	authToken := extractAuthToken(ctx)
	peer, unreachable := s.peerPool.FindContainerPeer(username, authToken)
	if peer == nil {
		if len(unreachable) > 0 {
			return nil, status.Errorf(codes.Unavailable, "cannot find box %q: %d backend(s) unreachable", username, len(unreachable))
		}
		return nil, notFound
	}
	ctx, cancel := context.WithTimeout(ctx, boxHookForwardTimeout)
	defer cancel()
	body, code, err := peer.forwardPeerFetchCtx(ctx, http.MethodGet, "/v1/containers/"+url.PathEscape(username)+"/box-hook", authToken, nil)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "ask backend %s: %v", peer.ID, err)
	}
	if code != http.StatusOK {
		return nil, peerBoxHookError(peer.ID, code, body)
	}
	resp := &pb.GetBoxHookResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, resp); err != nil {
		return nil, status.Errorf(codes.Unavailable, "backend %s gave an unreadable answer", peer.ID)
	}
	return resp, nil
}

// peerGatewayError is the daemon's own error body (gateway.ErrorHandler):
// "code" is the HTTP status and the gRPC code is only in "error", which reads
// "rpc error: code = X desc = ...". It is the same shape the REST client reads
// for box files (#3548).
var peerGatewayError = regexp.MustCompile(`^rpc error: code = ([A-Za-z]+) desc = `)

// peerGRPCCodes maps codes.Code.String() back to the code.
var peerGRPCCodes = func() map[string]codes.Code {
	m := map[string]codes.Code{}
	for c := codes.Canceled; c <= codes.Unauthenticated; c++ { // OK is never an error
		m[c.String()] = c
	}
	return m
}()

// peerBoxHookError gives back the gRPC code a peer's reply carried, read from
// the daemon's error text, never from "code" (an HTTP status). The peer was
// just found to hold the box, so a bare "Not Found" means it has no such
// route. A body that is not the daemon's shape says nothing about the RPC, so
// it is a transport failure.
func peerBoxHookError(peerID string, httpCode int, body []byte) error {
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &e)
	if m := peerGatewayError.FindStringSubmatch(e.Error); m != nil {
		if code, known := peerGRPCCodes[m[1]]; known {
			if code == codes.NotFound && (e.Message == http.StatusText(http.StatusNotFound) || e.Message == "") {
				code = codes.Unimplemented
			}
			return status.Errorf(code, "backend %s could not read the box's agent-box", peerID)
		}
	}
	if httpCode == http.StatusNotFound {
		return status.Errorf(codes.Unimplemented, "backend %s could not read the box's agent-box", peerID)
	}
	return status.Errorf(codes.Unavailable, "backend %s returned status %d", peerID, httpCode)
}
