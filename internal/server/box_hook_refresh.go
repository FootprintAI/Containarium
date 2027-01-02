package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// DaemonCapBoxHookRefresh says this daemon replaces a box's agent-box
// (RefreshBoxHook, #4481). Like box_hook_info it describes only the daemon
// asked: a box on a peer that lacks the route answers Unimplemented.
const DaemonCapBoxHookRefresh = "box_hook_refresh"

const (
	// agentBoxSystemPath is the file a refresh replaces.
	agentBoxSystemPath = "/usr/local/bin/agent-box"
	// agentBoxBaseEnv overrides the release download base, for hosts that
	// mirror releases. The release tag is appended to it.
	agentBoxBaseEnv     = "CONTAINARIUM_AGENT_BOX_BASE_URL"
	agentBoxDefaultBase = "https://github.com/footprintai/containarium/releases/download"
	agentBoxAsset       = "agent-box-linux-amd64"
	// agentBoxMaxBytes bounds one download; the binary is a small fraction of it.
	agentBoxMaxBytes = 200 << 20
	// agentBoxDownloadTimeout bounds the fetch; boxHookRefreshForwardTimeout
	// bounds a forwarded refresh, which does the same fetch on the peer.
	agentBoxDownloadTimeout      = 5 * time.Minute
	boxHookRefreshForwardTimeout = agentBoxDownloadTimeout + time.Minute
)

// A release is a tag name, never a path or a URL.
var agentBoxReleaseRe = regexp.MustCompile(`^v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`)

// RefreshBoxHook replaces a running box's agent-box with a named release
// (#4481). The daemon downloads it, checks it against the caller's sha256
// before the box is touched, pushes it to a fresh name and renames it over the
// old file, so a running agent-box keeps its inode. A stopped box is refused,
// never started.
func (s *ContainerServer) RefreshBoxHook(ctx context.Context, req *pb.RefreshBoxHookRequest) (*pb.RefreshBoxHookResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersWrite); err != nil {
		return nil, err
	}
	username := req.GetUsername()
	if err := validateBoxRunOwner(username); err != nil {
		return nil, err
	}
	if err := auth.AuthorizeTenant(ctx, username); err != nil {
		return nil, err
	}
	// An older agent-box may enforce less, so putting one back is an operator's
	// decision, not the box owner's.
	if req.GetAllowDowngrade() {
		if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
			return nil, err
		}
	}
	if !agentBoxReleaseRe.MatchString(req.GetRelease()) {
		return nil, status.Error(codes.InvalidArgument, "release must be a tag such as v1.2.3")
	}
	if !boxHookSHARe.MatchString(req.GetSha256()) {
		return nil, status.Error(codes.InvalidArgument, "sha256 must be 64 lower-case hex characters")
	}

	ref := box.BoxRef{Tenant: username}
	info, err := s.boxes().Get(ctx, ref)
	if err != nil || info == nil {
		return s.refreshBoxHookOnPeer(ctx, req)
	}
	if info.State != pb.ContainerState_CONTAINER_STATE_RUNNING {
		return nil, status.Errorf(codes.FailedPrecondition, "box %q is not running; it was not started", username)
	}
	files, ok := s.boxes().(box.ExecCapable)
	exec := s.boxRunExecFn()
	if !ok || exec == nil {
		return nil, status.Error(codes.Unimplemented, "this backend cannot replace a file in a box")
	}

	// One refresh per box at a time, from the first probe to the last: the
	// downgrade rule compares against the version read here, and a second
	// refresh renaming in between would make that comparison stale.
	mu, _ := s.boxHookLocks.LoadOrStore(username, &sync.Mutex{})
	lock := mu.(*sync.Mutex)
	if !lock.TryLock() {
		return nil, status.Errorf(codes.Aborted, "another refresh is running on box %q; retry once it has returned", username)
	}
	defer lock.Unlock()

	before, err := probeAgentBox(exec, username, agentBoxSystemPath)
	if err != nil {
		return nil, err
	}
	switch before.GetStatus() {
	case pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT, pb.BoxHookStatus_BOX_HOOK_STATUS_UNREADABLE:
	case pb.BoxHookStatus_BOX_HOOK_STATUS_NOT_INSTALLED:
		return nil, status.Errorf(codes.FailedPrecondition, "box %q has no agent-box to replace; recreate the box", username)
	default:
		return nil, status.Errorf(codes.FailedPrecondition, "the agent-box of box %q is not trusted and was left alone", username)
	}

	binary, err := s.downloadAgentBox(ctx, req.GetRelease(), req.GetSha256())
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return nil, status.Error(codes.Internal, "could not name the new file")
	}
	staged := "/usr/local/bin/.agent-box.new-" + hex.EncodeToString(nonce)
	failed := status.Errorf(codes.Unavailable, "could not replace the agent-box of box %q", username)
	renamed := false
	defer func() {
		if !renamed {
			_, _ = exec(username+"-container", "rm -f "+shellSingleQuote(staged))
		}
	}()
	if err := files.WriteFile(ctx, ref, staged, binary, "0755"); err != nil {
		return nil, failed
	}

	// The staged file answers for itself: the digest as the box holds it, and
	// the version the downgrade rule compares.
	got, err := probeAgentBox(exec, username, staged)
	if err != nil {
		return nil, err
	}
	if got.GetSha256() != req.GetSha256() {
		return nil, status.Errorf(codes.DataLoss, "the file written to box %q does not match the requested sha256", username)
	}
	if got.GetStatus() != pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT {
		return nil, status.Errorf(codes.FailedPrecondition, "release %s does not report a version in box %q; nothing was changed", req.GetRelease(), username)
	}
	if !req.GetAllowDowngrade() && before.GetStatus() == pb.BoxHookStatus_BOX_HOOK_STATUS_PRESENT &&
		versionLess(got.GetVersion(), before.GetVersion()) {
		return nil, status.Errorf(codes.FailedPrecondition, "box %q has agent-box %s, newer than %s; an admin can replace it with allow_downgrade", username, before.GetVersion(), got.GetVersion())
	}

	if _, err := exec(username+"-container", "mv -f "+shellSingleQuote(staged)+" "+shellSingleQuote(agentBoxSystemPath)); err != nil {
		return nil, failed
	}
	renamed = true

	after, err := probeAgentBox(exec, username, agentBoxSystemPath)
	if err != nil {
		return nil, err
	}
	return &pb.RefreshBoxHookResponse{Before: before, After: after}, nil
}

// probeAgentBox applies the policed-run trust rule to one path in a box.
func probeAgentBox(exec boxScriptFunc, username, path string) (*pb.GetBoxHookResponse, error) {
	failed := status.Errorf(codes.Unavailable, "could not read the agent-box of box %q", username)
	out, err := exec(username+"-container", boxHookProbeScript([]string{path}, "0", boxHookTimeoutSeconds))
	if err != nil {
		return nil, failed
	}
	resp, err := parseBoxHookProbe(out)
	if err != nil {
		return nil, failed
	}
	return resp, nil
}

// downloadAgentBox fetches a release's agent-box and returns it only if it
// matches the digest.
func (s *ContainerServer) downloadAgentBox(ctx context.Context, release, digest string) ([]byte, error) {
	base := s.agentBoxBaseURL
	if base == "" {
		base = os.Getenv(agentBoxBaseEnv)
	}
	if base == "" {
		base = agentBoxDefaultBase
	}
	source := strings.TrimRight(base, "/") + "/" + release + "/" + agentBoxAsset
	failed := status.Errorf(codes.Unavailable, "could not download agent-box %s", release)

	ctx, cancel := context.WithTimeout(ctx, agentBoxDownloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, failed
	}
	resp, err := http.DefaultClient.Do(req) // #nosec G107 -- base is operator config; release is a validated tag name
	if err != nil {
		return nil, failed
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, failed
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, agentBoxMaxBytes+1))
	if err != nil || len(body) > agentBoxMaxBytes {
		return nil, failed
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, status.Errorf(codes.DataLoss, "agent-box %s does not match the requested sha256; the box was not touched", release)
	}
	return body, nil
}

// versionLess compares two bare x.y.z versions, as the probe reports them.
func versionLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, _ := strconv.Atoi(as[i])
		y, _ := strconv.Atoi(bs[i])
		if x != y {
			return x < y
		}
	}
	return false
}

// refreshBoxHookOnPeer forwards the refresh to the backend that holds the box.
// A peer's request is not sent on (#4869).
func (s *ContainerServer) refreshBoxHookOnPeer(ctx context.Context, req *pb.RefreshBoxHookRequest) (*pb.RefreshBoxHookResponse, error) {
	username := req.GetUsername()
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
	payload, err := protojson.Marshal(req)
	if err != nil {
		return nil, status.Error(codes.Internal, "could not encode the request")
	}
	ctx, cancel := context.WithTimeout(ctx, boxHookRefreshForwardTimeout)
	defer cancel()
	body, code, err := peer.longRunning().forwardPeerFetchCtx(ctx, http.MethodPost, "/v1/containers/"+url.PathEscape(username)+"/box-hook:refresh", authToken, payload)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "ask backend %s: %v", peer.ID, err)
	}
	if code != http.StatusOK {
		return nil, peerBoxHookRefreshError(peer.ID, code, body)
	}
	resp := &pb.RefreshBoxHookResponse{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, resp); err != nil {
		return nil, status.Errorf(codes.Unavailable, "backend %s gave an unreadable answer", peer.ID)
	}
	return resp, nil
}

// peerBoxHookRefreshError keeps the peer's gRPC code, as peerBoxHookError does.
func peerBoxHookRefreshError(peerID string, httpCode int, body []byte) error {
	code := status.Code(peerBoxHookError(peerID, httpCode, body))
	return status.Errorf(code, "backend %s could not refresh the box's agent-box", peerID)
}
