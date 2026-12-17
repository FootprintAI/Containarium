package server

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/guardraildropin"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A hook that started and left no row (#4385). The kernel tells the daemon
// that the agent's client started the managed hook binary; the hook's row
// names its own process. A start with no row, once the box's rows of that
// time were collected, is a box gap (HOOK_NO_ROW), noted in the box-loss
// ledger like the recorder's other drops.
//
// Only what can be told honestly is judged:
//
//   - The match key is the hook's pid in the box's pid namespace, which the
//     hook writes and the daemon reads from /proc/<host pid>/status (NSpid)
//     as it follows the start, with the row's time near the start's. A
//     process already gone by then, one in a pid namespace nested inside the
//     box, or one whose parent or executable is not what the kernel record
//     says, is not judged.
//   - A start is judged only where the same client process, running the same
//     hook binary (device, inode, size, times), has a start matched to a row
//     at or before it in this period of following the box. That proves the
//     binary writes rows that name their process, that the trace switch was
//     on, and that the client's rows reach a spool the daemon collects. So an
//     older pinned hook, a hook started by hand or by the install's smoke
//     test, and a start before the switch file was written are not judged.
//   - Only PreToolUse and PostToolUse starts are judged: a hook with the
//     trace on writes a row for each. UserPromptSubmit writes none when the
//     prompt wrapper recorded the prompt; it can only prove a client. The
//     other events write no row.
//   - Not where the box's rows of that time are known lost (already a
//     HOOK_ROWS_LOST gap) or a round skipped rows it could not read, and not
//     after the daemon was told the box's trace is being switched off.
const (
	// hookGapWindow is how far apart the kernel's record of a hook start (the
	// time the daemon read it from the ring) and the hook's row (stamped as
	// the hook began writing it) may be.
	hookGapWindow = 30 * time.Second
	// Bounds per box. A start past its bound is dropped unjudged; a row past
	// its bound is forgotten, and starts it could have matched are not judged.
	hookGapMaxStarts = 4096
	hookGapMaxRows   = 8192
	hookGapMaxProven = 256
)

var agentSource = []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT}

// hookProc is what /proc says of a hook process the kernel saw start.
type hookProc struct {
	nsPID uint32 // in the box's pid namespace
	exe   exeIdentity
}

// hookProcReader reads it; ok is false when it cannot be told honestly.
type hookProcReader interface {
	HookProc(hostPID, ppid uint32) (hookProc, bool)
}

// procHookReader reads /proc in the daemon's (the host's) pid namespace. bin
// is the hook binary's path in the box; empty means the managed one.
type procHookReader struct{ root, bin string }

// HookProc implements hookProcReader. The process must still have the parent
// the kernel record names, run the managed hook binary, and sit one pid
// namespace below the reader (the box's own, not one nested in it).
func (p procHookReader) HookProc(hostPID, ppid uint32) (hookProc, bool) {
	dir := filepath.Join(p.root, strconv.FormatUint(uint64(hostPID), 10))
	raw, err := os.ReadFile(filepath.Join(dir, "status")) // #nosec G304 -- root is a constant (or a test fixture) and pid an integer
	if err != nil {
		return hookProc{}, false
	}
	var parent, ns []string
	for _, line := range bytes.Split(raw, []byte("\n")) {
		k, v, ok := strings.Cut(string(line), ":")
		if !ok {
			continue
		}
		switch k {
		case "PPid":
			parent = strings.Fields(v)
		case "NSpid":
			ns = strings.Fields(v)
		}
	}
	if len(parent) != 1 || parent[0] != strconv.FormatUint(uint64(ppid), 10) || len(ns) != 2 || ns[0] != strconv.FormatUint(uint64(hostPID), 10) {
		return hookProc{}, false
	}
	nsPID, err := strconv.ParseUint(ns[1], 10, 32)
	if err != nil || nsPID == 0 {
		return hookProc{}, false
	}
	exe := filepath.Join(dir, "exe")
	bin := p.bin
	if bin == "" {
		bin = guardraildropin.HookBinaryPath
	}
	if link, err := os.Readlink(exe); err != nil || link != bin {
		return hookProc{}, false
	}
	fi, err := os.Stat(exe)
	if err != nil {
		return hookProc{}, false
	}
	id, ok := exeIdentityOf(fi)
	if !ok {
		return hookProc{}, false
	}
	return hookProc{nsPID: uint32(nsPID), exe: id}, true // #nosec G115 -- parsed as 32 bits
}

// hookClient is one agent client process running one hook binary.
type hookClient struct {
	ppid   uint32
	pstart uint64
	exe    exeIdentity
}

type hookStart struct {
	at     time.Time
	nsPID  uint32
	client hookClient
	judged bool // PreToolUse or PostToolUse
}

type hookRowSeen struct {
	pid uint32
	at  time.Time
}

// hookGaps is one box's state, for one period of following it.
type hookGaps struct {
	off    bool // the trace is being switched off: nothing more is judged
	starts []hookStart
	rows   []hookRowSeen
	// proven: the earliest start of each client matched to a row.
	proven map[hookClient]time.Time
	// unsure: rows up to here may have been skipped or forgotten.
	unsure time.Time
	logged bool // the starts bound was hit and logged
}

// hookStartEvent is the hook event of a managed hook start, and whether a
// hook with the trace on writes a row for it. ok is false for anything else
// (`guardrail hook --help`, other events, other subcommands).
func hookStartEvent(rec ExecEventRecord) (judged, ok bool) {
	if !isHookExec(rec) || len(rec.Event.Argv) < 4 {
		return false, false
	}
	switch rec.Event.Argv[3] {
	case "PreToolUse", "PostToolUse":
		return true, true
	case "UserPromptSubmit":
		return false, true
	}
	return false, false
}

// readHookStart reads what a hook start needs from /proc, before r.mu is
// taken. ok is false when the start is not to be followed.
func (r *ExecTraceRecorder) readHookStart(rec ExecEventRecord) (hookStart, bool) {
	judged, ok := hookStartEvent(rec)
	if !ok || r.hookProcs == nil || r.parents == nil {
		return hookStart{}, false
	}
	hp, ok := r.hookProcs.HookProc(rec.Event.HostPID, rec.Event.PPID)
	if !ok {
		return hookStart{}, false
	}
	_, pstart, ok := r.parents.Parent(rec.Event.PPID)
	if !ok || pstart == 0 {
		return hookStart{}, false
	}
	return hookStart{at: rec.At, nsPID: hp.nsPID, client: hookClient{ppid: rec.Event.PPID, pstart: pstart, exe: hp.exe}, judged: judged}, true
}

// addStart keeps a start to be judged. Callers hold r.mu.
func (h *hookGaps) addStart(name string, s hookStart) {
	if h.off {
		return
	}
	if len(h.starts) >= hookGapMaxStarts {
		if !h.logged {
			log.Printf("[exec-trace] %q: more than %d hook starts wait for their rows; the oldest are not checked for a missing row", name, hookGapMaxStarts)
			h.logged = true
		}
		h.starts = h.starts[1:]
	}
	h.starts = append(h.starts, s)
}

// addRow keeps a collected row that names its hook. Callers hold r.mu.
func (h *hookGaps) addRow(pid uint32, at time.Time) {
	if h.off || pid == 0 {
		return
	}
	if len(h.rows) >= hookGapMaxRows {
		if t := h.rows[0].at.Add(hookGapWindow); t.After(h.unsure) {
			h.unsure = t
		}
		h.rows = h.rows[1:]
	}
	h.rows = append(h.rows, hookRowSeen{pid: pid, at: at})
}

// judge decides the starts whose rows have all been collected (rows stamped
// up to through) and returns the ones that left no row. Callers hold r.mu.
func (h *hookGaps) judge(through, lostThrough time.Time) []hookStart {
	if h.off {
		return nil
	}
	byPID := map[uint32][]time.Time{}
	for _, row := range h.rows {
		byPID[row.pid] = append(byPID[row.pid], row.at)
	}
	near := func(s hookStart) bool {
		for _, at := range byPID[s.nsPID] {
			if d := at.Sub(s.at); d >= -hookGapWindow && d <= hookGapWindow {
				return true
			}
		}
		return false
	}
	var ready, waiting, unmatched []hookStart
	for _, s := range h.starts {
		if s.at.Add(hookGapWindow).After(through) {
			waiting = append(waiting, s)
		} else {
			ready = append(ready, s)
		}
	}
	for _, s := range ready {
		if !near(s) {
			unmatched = append(unmatched, s)
			continue
		}
		if p, ok := h.proven[s.client]; ok && !s.at.Before(p) {
			continue
		}
		if _, ok := h.proven[s.client]; !ok && len(h.proven) >= hookGapMaxProven {
			continue
		}
		if h.proven == nil {
			h.proven = map[hookClient]time.Time{}
		}
		h.proven[s.client] = s.at
	}
	var noRow []hookStart
	for _, s := range unmatched {
		p, ok := h.proven[s.client]
		if s.judged && ok && !p.After(s.at) && s.at.After(lostThrough) && s.at.After(h.unsure) {
			noRow = append(noRow, s)
		}
	}
	h.starts = waiting
	horizon := through.Add(-2 * hookGapWindow)
	kept := h.rows[:0]
	for _, row := range h.rows {
		if !row.at.Before(horizon) {
			kept = append(kept, row)
		}
	}
	h.rows = kept
	return noRow
}

// judgeHooksLocked notes the box's hook starts that left no row. Callers
// hold r.mu.
func (r *ExecTraceRecorder) judgeHooksLocked(name string, b *execTraceBox, through time.Time) {
	for _, s := range b.hooks.judge(through, b.lostThrough) {
		b.stats.HookNoRow++
		r.noteLoss(name, pb.TraceGapReason_TRACE_GAP_REASON_HOOK_NO_ROW, agentSource, 1, s.at, s.at)
	}
}

// RowsUnreadable implements guardraildropin.TraceRowsUnreadable: a hook
// start up to readEnd may have left one of the rows the round skipped.
func (r *ExecTraceRecorder) RowsUnreadable(container string, readEnd time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.boxes[container]; b != nil && readEnd.After(b.hooks.unsure) {
		b.hooks.unsure = readEnd
	}
}

// TraceSwitchingOff is called before the daemon removes a box's trace switch
// file (or the hook with it): from then on, until the box is followed afresh,
// a hook start may rightly leave no row, so none is judged.
func (r *ExecTraceRecorder) TraceSwitchingOff(container string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.boxes[container]; b != nil {
		b.hooks = hookGaps{off: true}
	}
}
