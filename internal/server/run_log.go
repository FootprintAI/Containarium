package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The run journal's read path (#2096). The in-box runtime appends one
// JSON-lines file per run per member box (#2095, agent-runtime/src/journal.ts);
// TailRunLog serves byte windows of it, resumable by offset.
const (
	// runJournalRoot mirrors journal.ts JOURNAL_ROOT.
	runJournalRoot = "/var/log/agent-runtime/runs"

	tailRunLogDefaultBytes = 65536
	tailRunLogMaxBytes     = 262144
	tailRunLogMaxFollow    = 10
	tailRunLogPoll         = 500 * time.Millisecond

	// runEndedMarker is the prefix of the status line runJournaled writes
	// last ("run ended exit=N"), as JSON.stringify lays out its fields.
	runEndedMarker = `"kind":"status","text":"run ended`
)

// gatewayCallReader is the model gateway's per-run call log (modelgateway.CallLog).
type gatewayCallReader interface {
	Since(runID, skillID string, after int64) ([]*pb.GatewayCall, int64)
}

// SetGatewayCalls lets TailRunLog return the model-gateway calls recorded for a
// run next to its journal (#2928). Nil (the default) returns none.
func (s *AgentSkillServer) SetGatewayCalls(r gatewayCallReader) { s.gatewayCalls = r }

// boxScriptFunc runs a POSIX shell script inside a box and returns its stdout.
// A non-zero exit is an error. Production wraps the container manager; tests
// fake it.
type boxScriptFunc func(box, script string) (string, error)

// crewRunMembersFunc resolves a crew run id to its members' skill ids, entry
// skill first. ok=false means no crew run has that id.
type crewRunMembersFunc func(ctx context.Context, runID string) (members []string, ok bool, err error)

// recordSkillRunFunc persists a durable run->skill record for a standalone
// skill run (#2122), via the crew-run record store crew runs already use —
// CrewServer.recordSkillRun in production, wired by NewCrewServer the same
// way crewRunMembers is. Nil is a valid, silent no-op: a daemon (or test)
// with no CrewServer wired just keeps pre-#2122 behavior — the in-memory
// runIndex resolves the run until this process exits, and a restart loses it,
// exactly as before.
//
// box is the container the run was provisioned in (#4598), kept on the record
// so TailRunLog reads an ended run's journal from it without a search.
type recordSkillRunFunc func(ctx context.Context, runID, skillID, box string) error

// skillRunBoxFunc reads back the box a standalone skill run's durable record
// names (#4598). ok=false when there is no skill-run record for runID or it
// names no box (a record written before the box was kept).
type skillRunBoxFunc func(ctx context.Context, runID string) (skillID, box string, ok bool, err error)

// crewRunBoxFunc reads back the box a crew run's durable record names for one
// of its members (#4672). ok=false when there is no crew-run record for runID
// or it names no box for skillID (a record written before member boxes were
// kept).
type crewRunBoxFunc func(ctx context.Context, runID, skillID string) (box string, ok bool, err error)

// reapSkillRunFunc removes a standalone skill run's durable record, called by
// the run-journal reaper for every run id whose journal directory it reaps
// (#2122) — crew and skill run ids alike. Implementations must ignore any id
// that names a crew run; CrewServer.reapSkillRunRecord does, via
// CrewRunStore.DeleteSkillRun. Nil is a valid, silent no-op.
type reapSkillRunFunc func(ctx context.Context, runID string) error

// memberBox is a skill's shared box, the one crew members and every run with
// no owner use (boxContainerFor with no owner).
func memberBox(skillID string) string { return boxContainerFor("", skillID) }

// maxOwnerBoxProbes bounds how many owner boxes of one skill runBox searches
// for a run's journal when nothing recorded the run's box.
const maxOwnerBoxProbes = 32

// runBox is the container holding skillID's journal for runID: the skill's
// shared box, or the owner box the run was made in. A journal must come from
// exactly one box, the one the run was provisioned in, so that box is read
// from what recorded it, in order: the run registry (a live run), this
// process's run index, and the run's durable record. Only when none of them
// names a box (a record written before boxes were kept, or a record that
// could not be written) are the shared box and the stamped owner boxes of
// skillID checked for the journal file, at most maxOwnerBoxProbes owner
// boxes; a journal present in more than one of them is refused, and when
// none holds it the shared box is returned and the read reports the journal
// missing, as before.
func (s *AgentSkillServer) runBox(ctx context.Context, exec boxScriptFunc, runID, skillID string) (string, error) {
	shared := boxContainerFor("", skillID)
	known := func(box string) bool { return box == shared || hasOwnerBoxShapeFor(box, skillID) }
	if s.runs != nil {
		if info, ok := s.runs.Get(runID); ok && info.SkillID == skillID && known(info.Box) {
			return info.Box, nil
		}
	}
	if box := s.runIndex.box(runID, skillID); known(box) {
		return box, nil
	}
	if s.skillRunBox != nil {
		id, box, ok, err := s.skillRunBox(ctx, runID)
		if err != nil {
			return "", status.Errorf(codes.Internal, "look up run %q: %v", runID, err)
		}
		if ok && id == skillID && known(box) {
			return box, nil
		}
	}
	if s.crewRunBox != nil {
		box, ok, err := s.crewRunBox(ctx, runID, skillID)
		if err != nil {
			return "", status.Errorf(codes.Internal, "look up run %q: %v", runID, err)
		}
		// A crew member's box has the owner shape, so known() settles it without a
		// listing. A graph run keeps one box per node, which need not, so such a
		// box is served only while it still exists: serving one deleted since the
		// record was written makes the read answer Unavailable instead of
		// reporting the journal missing.
		if ok && (known(box) || s.boxStillExists(box)) {
			return box, nil
		}
	}
	list := s.listBoxes()
	if list == nil {
		return shared, nil
	}
	boxes, err := list()
	if err != nil {
		return shared, nil
	}
	var owners []string
	for _, c := range boxes {
		if isOwnerBoxOf(c, skillID) {
			owners = append(owners, c.Name)
		}
	}
	if len(owners) == 0 {
		return shared, nil
	}
	check := "[ -f " + shellSingleQuote(journalFile(runID, skillID)) + " ] && echo yes || true"
	if len(owners) > maxOwnerBoxProbes {
		// Too many boxes to search: only the shared box.
		if out, err := exec(shared, check); err == nil && strings.TrimSpace(out) == "yes" {
			return shared, nil
		}
		return "", status.Errorf(codes.FailedPrecondition,
			"skill %q has %d owner boxes, more than the %d searched for an ended run's journal; read it while the run is live, or as an operator inside its box",
			skillID, len(owners), maxOwnerBoxProbes)
	}
	var holders []string
	for _, name := range append([]string{shared}, owners...) {
		if out, err := exec(name, check); err == nil && strings.TrimSpace(out) == "yes" {
			holders = append(holders, name)
		}
	}
	switch len(holders) {
	case 0:
		return shared, nil
	case 1:
		return holders[0], nil
	default:
		return "", status.Errorf(codes.FailedPrecondition,
			"the journal of run %q for skill %q is present in %d boxes; refusing to choose one", runID, skillID, len(holders))
	}
}

// boxStillExists reports whether a box a run record names is still there. A
// listing that cannot be taken answers true, so an unreadable daemon keeps
// serving the recorded box rather than losing it.
func (s *AgentSkillServer) boxStillExists(name string) bool {
	if name == "" {
		return false
	}
	list := s.listBoxes()
	if list == nil {
		return true
	}
	boxes, err := list()
	if err != nil {
		return true
	}
	for _, c := range boxes {
		if c.Name == name {
			return true
		}
	}
	return false
}

// listBoxes is the container listing runBox searches: the boxList override,
// else the container manager's; nil when neither is wired.
func (s *AgentSkillServer) listBoxes() func() ([]incus.ContainerInfo, error) {
	if s.boxList != nil {
		return s.boxList
	}
	if s.recipes != nil && s.recipes.containers != nil && s.recipes.containers.manager != nil {
		return s.recipes.containers.manager.List
	}
	return nil
}

// journalFile is <root>/<run_id>/<skill_id>.jsonl. Both ids must already have
// passed validRunPathID.
func journalFile(runID, skillID string) string {
	return runJournalRoot + "/" + runID + "/" + skillID + ".jsonl"
}

// validRunPathID reports whether id is safe as a single path segment: the
// daemon's runIDPattern, minus "." and "..". Same rule as journal.ts checkId.
func validRunPathID(id string) bool {
	return id != "." && id != ".." && runIDPattern.MatchString(id)
}

// runMemberIndex remembers which skills were provisioned under each run id,
// in provisioning order, so a skill run can still be tailed after its lease
// ends (the run registry forgets it then). In memory only: after a daemon
// restart a skill run's journal is reachable again only through a crew run
// record. Entries older than the journal retention window are dropped.
type runMemberIndex struct {
	mu      sync.Mutex
	members map[string][]string
	added   map[string]time.Time
	// boxes is the container each member was provisioned in, keyed by
	// runMemberKey (#4598).
	boxes map[string]string
}

func runMemberKey(runID, skillID string) string { return runID + "\x00" + skillID }

func (x *runMemberIndex) add(runID, skillID string, now time.Time, retention time.Duration) {
	x.addInBox(runID, skillID, "", now, retention)
}

// addInBox is add, also remembering the box the member was provisioned in.
func (x *runMemberIndex) addInBox(runID, skillID, box string, now time.Time, retention time.Duration) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.members == nil {
		x.members, x.added, x.boxes = map[string][]string{}, map[string]time.Time{}, map[string]string{}
	}
	for id, t := range x.added {
		if now.Sub(t) > retention {
			for _, m := range x.members[id] {
				delete(x.boxes, runMemberKey(id, m))
			}
			delete(x.members, id)
			delete(x.added, id)
		}
	}
	if box != "" {
		x.boxes[runMemberKey(runID, skillID)] = box
	}
	for _, m := range x.members[runID] {
		if m == skillID {
			return
		}
	}
	x.members[runID] = append(x.members[runID], skillID)
	x.added[runID] = now
}

// box is the container skillID was provisioned in for runID, "" when not
// known.
func (x *runMemberIndex) box(runID, skillID string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.boxes[runMemberKey(runID, skillID)]
}

func (x *runMemberIndex) get(runID string) []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]string(nil), x.members[runID]...)
}

// runMembers resolves a run id to its member skills, entry skill first: a
// crew run from its (durable) run record, else a skill run from the index.
func (s *AgentSkillServer) runMembers(ctx context.Context, runID string) ([]string, error) {
	if s.crewRunMembers != nil {
		members, ok, err := s.crewRunMembers(ctx, runID)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "look up run %q: %v", runID, err)
		}
		if ok && len(members) > 0 {
			return members, nil
		}
	}
	if members := s.runIndex.get(runID); len(members) > 0 {
		return members, nil
	}
	return nil, status.Errorf(codes.NotFound, "run %q not found", runID)
}

// boxScript returns the exec seam: the injected fake, else the container
// manager.
func (s *AgentSkillServer) boxScript() boxScriptFunc {
	if s.execScript != nil {
		return s.execScript
	}
	if s.recipes == nil || s.recipes.containers == nil || s.recipes.containers.manager == nil {
		return nil
	}
	mgr := s.recipes.containers.manager
	return func(box, script string) (string, error) {
		out, stderr, code, err := mgr.ExecWithExitCode(box, []string{"sh", "-c", script})
		if err != nil {
			return "", err
		}
		if code != 0 {
			return "", fmt.Errorf("exit %d: %s", code, strings.TrimSpace(stderr))
		}
		return out, nil
	}
}

// journalWindow is one read of a journal file.
type journalWindow struct {
	exists bool
	size   int64
	// lastEnded: the file's last line is a "run ended" status line.
	lastEnded bool
	// raw holds up to max+1 bytes from the offset; the extra byte only
	// signals truncation.
	raw []byte
}

// journalReadScript reads the file's size and whether its last line is a
// "run ended" status line, then up to limit bytes from offset: never the
// whole file. The first stdout line is "missing" or "<size> <0|1>"; the
// bytes after it are the chunk.
func journalReadScript(path string, offset int64, limit int) string {
	q := shellSingleQuote(path)
	return fmt.Sprintf(`f=%s
[ -f "$f" ] || { echo missing; exit 0; }
size=$(wc -c < "$f" | tr -d ' ')
ended=0
tail -n 1 "$f" | grep -qF %s && ended=1
echo "$size $ended"
tail -c +%d "$f" | head -c %d
`, q, shellSingleQuote(runEndedMarker), offset+1, limit)
}

func readJournalWindow(exec boxScriptFunc, box, path string, offset int64, limit int) (journalWindow, error) {
	out, err := exec(box, journalReadScript(path, offset, limit))
	if err != nil {
		return journalWindow{}, err
	}
	header, rest, found := strings.Cut(out, "\n")
	if header == "missing" {
		return journalWindow{}, nil
	}
	fields := strings.Fields(header)
	if !found || len(fields) != 2 {
		return journalWindow{}, fmt.Errorf("unexpected journal read header %q", header)
	}
	size, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return journalWindow{}, fmt.Errorf("unexpected journal size %q", fields[0])
	}
	return journalWindow{exists: true, size: size, lastEnded: fields[1] == "1", raw: []byte(rest)}, nil
}

// TailRunLog returns one byte window of a run member's journal (#2096).
func (s *AgentSkillServer) TailRunLog(ctx context.Context, req *pb.TailRunLogRequest) (*pb.TailRunLogResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRead); err != nil {
		return nil, err
	}
	// Both ids become path segments inside the box: validate before anything
	// else touches them.
	if !validRunPathID(req.GetRunId()) {
		return nil, status.Errorf(codes.InvalidArgument, "run_id must match %s and not be . or ..", runIDPattern.String())
	}
	if req.GetSkillId() != "" && !validRunPathID(req.GetSkillId()) {
		return nil, status.Errorf(codes.InvalidArgument, "skill_id must match %s and not be . or ..", runIDPattern.String())
	}
	if req.GetStartOffset() < 0 {
		return nil, status.Error(codes.InvalidArgument, "start_offset must be >= 0")
	}
	// A run-bound token (an in-box agent) reads only its own run.
	if claim, ok := auth.RunIDFromGRPCContext(ctx); ok && claim != req.GetRunId() {
		return nil, status.Errorf(codes.PermissionDenied, "token is bound to run %q", claim)
	}
	maxBytes := int(req.GetMaxBytes())
	switch {
	case maxBytes <= 0:
		maxBytes = tailRunLogDefaultBytes
	case maxBytes > tailRunLogMaxBytes:
		maxBytes = tailRunLogMaxBytes
	}
	follow := time.Duration(min(max(req.GetFollowSeconds(), 0), tailRunLogMaxFollow)) * time.Second

	members, err := s.runMembers(ctx, req.GetRunId())
	if err != nil {
		return nil, err
	}
	skillID := req.GetSkillId()
	if skillID == "" {
		skillID = members[0]
	} else if !peersContain(members, skillID) {
		return nil, status.Errorf(codes.InvalidArgument, "skill %q is not a member of run %q (members: %s)",
			skillID, req.GetRunId(), strings.Join(members, ","))
	}
	if err := auth.AuthorizeTenant(ctx, agentBoxPrefix+skillID); err != nil {
		return nil, err
	}
	exec := s.boxScript()
	if exec == nil {
		return nil, status.Error(codes.Unavailable, "no container backend to read the journal from")
	}

	box, err := s.runBox(ctx, exec, req.GetRunId(), skillID)
	if err != nil {
		return nil, err
	}
	path := journalFile(req.GetRunId(), skillID)
	if box != memberBox(skillID) {
		// An owner's box holds that owner's runs. A non-admin token passes
		// the tenant check above with the skill's name alone, so it may read
		// an owner box's journal only when it is bound to this very run.
		if _, roles, _ := auth.SubjectFromGRPCContext(ctx); !auth.HasRole(roles, auth.RoleAdmin) {
			if claim, ok := auth.RunIDFromGRPCContext(ctx); !ok || claim != req.GetRunId() {
				return nil, status.Error(codes.PermissionDenied, "not authorized for this run")
			}
		}
	}
	offset := req.GetStartOffset()
	poll := s.runLogPoll
	if poll <= 0 {
		poll = tailRunLogPoll
	}
	deadline := time.Now().Add(follow)
	var resp *pb.TailRunLogResponse
	var w journalWindow
	var calls []*pb.GatewayCall
	callsNext := req.GetGatewayAfterSeq()
	for {
		w, err = readJournalWindow(exec, box, path, offset, maxBytes+1)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "read journal of %q on %s: %v", skillID, box, err)
		}
		resp = windowResponse(w, offset, maxBytes)
		if s.gatewayCalls != nil {
			calls, callsNext = s.gatewayCalls.Since(req.GetRunId(), skillID, req.GetGatewayAfterSeq())
		}
		if len(resp.Chunk) > 0 || len(calls) > 0 || resp.Ended || !time.Now().Add(poll).Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		case <-time.After(poll):
		}
	}

	resp.GatewayCalls, resp.GatewayNextSeq = calls, callsNext
	for _, m := range members {
		if (m == skillID && w.exists) || (m != skillID && s.journalExists(ctx, exec, m, req.GetRunId())) {
			resp.SkillIds = append(resp.SkillIds, m)
		}
	}
	return resp, nil
}

// windowResponse turns one read into the response: at most maxBytes of chunk,
// and ended only once the reader is at the end of a file whose last line is
// "run ended" (so a --follow loop never stops before the last byte).
func windowResponse(w journalWindow, offset int64, maxBytes int) *pb.TailRunLogResponse {
	chunk := w.raw
	truncated := len(chunk) > maxBytes
	if truncated {
		chunk = chunk[:maxBytes]
	}
	end := offset + int64(len(chunk))
	return &pb.TailRunLogResponse{
		Chunk:     chunk,
		EndOffset: end,
		Truncated: truncated,
		Ended:     w.exists && w.lastEnded && !truncated && end >= w.size,
	}
}

func (s *AgentSkillServer) journalExists(ctx context.Context, exec boxScriptFunc, skillID, runID string) bool {
	box, err := s.runBox(ctx, exec, runID, skillID)
	if err != nil {
		return false
	}
	out, err := exec(box, "[ -f "+shellSingleQuote(journalFile(runID, skillID))+" ] && echo yes || true")
	return err == nil && strings.TrimSpace(out) == "yes"
}

// taskRunID decides which run a delegated task is journaled under. A caller
// whose token is bound to a run (an in-box agent) may only journal into that
// run: an absent run_id is stamped with the claim, a different one is
// refused, so one box cannot write into another run's journal. A caller with
// no run claim (the operator driving a crew) keeps what it asked for.
func taskRunID(ctx context.Context, requested string) (string, error) {
	claim, ok := auth.RunIDFromGRPCContext(ctx)
	if !ok || requested == claim {
		return requested, nil
	}
	if requested == "" {
		return claim, nil
	}
	return "", status.Errorf(codes.PermissionDenied, "run_id %q differs from the caller's run %q", requested, claim)
}
