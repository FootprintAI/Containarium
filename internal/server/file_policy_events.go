package server

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	// filePolicyReplayRing bounds the in-memory history behind
	// StreamFilePolicyEventsRequest.since. Events are not written to the audit
	// log one by one; this ring is the only history.
	filePolicyReplayRing = 4096
	// filePolicySubscriberBuffer is the per-stream channel depth; a subscriber
	// that lets it fill is dropped rather than ever blocking the ring consumer.
	filePolicySubscriberBuffer = 256
	// filePolicyAuditQuiet is the longest an audit row repeats for one
	// (container, listed path, decision): the kernel emits up to ten events a
	// second per file, and a process hammering a listed file must not flood the
	// audit chain. Suppressed events are counted into the next row.
	filePolicyAuditQuiet = time.Minute

	// Audit actions (#4014).
	AuditFilePolicyDenyEnforced = "file_policy.deny_enforced"
	AuditFilePolicyDenyLogged   = "file_policy.deny_logged"
)

// FilePolicyRecord is one attributed kernel decision.
type FilePolicyRecord struct {
	Container  string
	TenantID   string
	At         time.Time
	Op         pb.FilePolicyOp
	Decision   pb.FilePolicyDecision
	PolicyPath string
	PID        uint32
	Comm       string
	// Inode is set when PolicyPath is empty (#4009).
	Inode uint64
}

// filePolicyAttributor maps a kernel decision to its box and the policy entry
// that matched. ok is false when the cgroup or file is no longer known (a box
// that just stopped).
type filePolicyAttributor func(cgroup uint64, dev uint32, ino uint64) (container, tenant, policyPath string, ok bool)

// filePolicyAuditSink is what *audit.Store provides.
type filePolicyAuditSink interface {
	Log(ctx context.Context, e *audit.AuditEntry) error
}

type filePolicySubscriber struct {
	container string
	ch        chan FilePolicyRecord
}

type auditSeriesKey struct {
	container, path string
	decision        pb.FilePolicyDecision
}

type auditSeries struct {
	last       time.Time
	suppressed int
}

// FilePolicyEvents is the userspace half of the kernel decision stream (#4014):
// it attributes each decision to its box and policy entry, keeps a bounded
// replay ring, fans out to StreamFilePolicyEvents subscribers, and writes
// rate-limited audit rows. A subscriber that falls behind is dropped; the ring
// consumer never waits.
type FilePolicyEvents struct {
	attribute filePolicyAttributor
	audit     filePolicyAuditSink
	now       func() time.Time

	mu           sync.Mutex
	status       string
	ring         []FilePolicyRecord
	ringHead     int
	subs         map[int]*filePolicySubscriber
	nextSub      int
	unattributed uint64
	subsDropped  uint64
	series       map[auditSeriesKey]*auditSeries

	engine func(threatdetect.FilePolicyEvent) // nil = findings off
	stats  func() (netbpf.FileStats, error)   // nil = no kernel counters
	hook   netbpf.FileHookPath                // 0 = not attached
	// unavailableBoxes lists the boxes the policy cannot work in; nil = none known.
	unavailableBoxes func() []*pb.FilePolicyUnavailableBox
}

// NewFilePolicyEvents builds the hub. audit may be nil (no audit rows).
func NewFilePolicyEvents(attribute filePolicyAttributor, audit filePolicyAuditSink) *FilePolicyEvents {
	return &FilePolicyEvents{
		attribute: attribute,
		audit:     audit,
		now:       time.Now,
		status:    "unavailable (not started)",
		subs:      map[int]*filePolicySubscriber{},
		series:    map[auditSeriesKey]*auditSeries{},
	}
}

// SetEngineHook wires the threat-detection engine's file-policy consumer
// (Engine.OnFilePolicy). Call it before decisions flow; nil leaves the hub
// stream-and-audit only.
func (h *FilePolicyEvents) SetEngineHook(fn func(threatdetect.FilePolicyEvent)) {
	h.mu.Lock()
	h.engine = fn
	h.mu.Unlock()
}

// SetStatsSource wires the kernel counters (netbpf.FilePolicy.Stats).
func (h *FilePolicyEvents) SetStatsSource(fn func() (netbpf.FileStats, error)) {
	h.mu.Lock()
	h.stats = fn
	h.mu.Unlock()
}

// SetUnavailableBoxesSource wires the list of boxes the policy cannot work in
// (FilePolicyWatcher.UnavailableBoxes, #4144).
func (h *FilePolicyEvents) SetUnavailableBoxesSource(fn func() []*pb.FilePolicyUnavailableBox) {
	h.mu.Lock()
	h.unavailableBoxes = fn
	h.mu.Unlock()
}

// UnavailableBoxes lists the running boxes the policy cannot work in.
func (h *FilePolicyEvents) UnavailableBoxes() []*pb.FilePolicyUnavailableBox {
	h.mu.Lock()
	fn := h.unavailableBoxes
	h.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn()
}

// SetHookPath records which kernel entry point is attached (#4008).
func (h *FilePolicyEvents) SetHookPath(p netbpf.FileHookPath) {
	h.mu.Lock()
	h.hook = p
	h.mu.Unlock()
}

// HookPath is the attached entry point, in the API's enum.
func (h *FilePolicyEvents) HookPath() pb.FilePolicyHookPath {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch h.hook {
	case netbpf.FileHookPathFmodRet:
		return pb.FilePolicyHookPath_FILE_POLICY_HOOK_PATH_FMOD_RET
	case netbpf.FileHookPathBPFLSM:
		return pb.FilePolicyHookPath_FILE_POLICY_HOOK_PATH_BPF_LSM
	}
	return pb.FilePolicyHookPath_FILE_POLICY_HOOK_PATH_UNSPECIFIED
}

// Counters reads the kernel counters; ok is false when no source is wired or
// the read failed (a failed read is not reported as zeros).
func (h *FilePolicyEvents) Counters() (netbpf.FileStats, bool) {
	h.mu.Lock()
	fn := h.stats
	h.mu.Unlock()
	if fn == nil {
		return netbpf.FileStats{}, false
	}
	st, err := fn()
	if err != nil {
		return netbpf.FileStats{}, false
	}
	return st, true
}

// SetStatus records whether the decision stream is flowing: "ok" or
// "unavailable (<reason>)". Anything but "ok" ends open streams.
func (h *FilePolicyEvents) SetStatus(s string) {
	h.mu.Lock()
	h.status = s
	if s != "ok" {
		for id, sub := range h.subs {
			close(sub.ch)
			delete(h.subs, id)
		}
	}
	h.mu.Unlock()
}

// Status is "ok" or "unavailable (<reason>)".
func (h *FilePolicyEvents) Status() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.status
}

// Unattributed counts decisions whose box or file was no longer known.
func (h *FilePolicyEvents) Unattributed() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.unattributed
}

// SubscribersDropped counts streams dropped for falling behind.
func (h *FilePolicyEvents) SubscribersDropped() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.subsDropped
}

// OnDecision is the ring consumer's sink.
func (h *FilePolicyEvents) OnDecision(d netbpf.FileDecision) {
	container, tenant, path, ok := h.attribute(d.CgroupID, d.Dev, d.Ino)
	if !ok {
		h.mu.Lock()
		h.unattributed++
		h.mu.Unlock()
		return
	}
	rec := FilePolicyRecord{
		Container: container, TenantID: tenant, At: h.now(), PolicyPath: path, PID: d.PID, Comm: d.Comm,
		Op:       pb.FilePolicyOp_FILE_POLICY_OP_OPEN,
		Decision: pb.FilePolicyDecision_FILE_POLICY_DECISION_LOGGED,
	}
	switch d.Hook {
	case netbpf.FileHookExec:
		rec.Op = pb.FilePolicyOp_FILE_POLICY_OP_EXEC
	case netbpf.FileHookWrite:
		rec.Op = pb.FilePolicyOp_FILE_POLICY_OP_WRITE
	case netbpf.FileHookMmap:
		rec.Op = pb.FilePolicyOp_FILE_POLICY_OP_MMAP
	}
	if path == "" {
		rec.Inode = d.Ino
	}
	if d.Denied {
		rec.Decision = pb.FilePolicyDecision_FILE_POLICY_DECISION_DENIED
	}

	h.mu.Lock()
	if len(h.ring) < filePolicyReplayRing {
		h.ring = append(h.ring, rec)
	} else {
		h.ring[h.ringHead] = rec
		h.ringHead = (h.ringHead + 1) % filePolicyReplayRing
	}
	for id, sub := range h.subs {
		if sub.container != "" && sub.container != rec.Container {
			continue
		}
		select {
		case sub.ch <- rec:
		default:
			close(sub.ch)
			delete(h.subs, id)
			h.subsDropped++
		}
	}
	row, suppressed := h.auditDue(rec)
	engine := h.engine
	h.mu.Unlock()
	if row {
		h.writeAudit(rec, suppressed)
	}
	if engine != nil {
		engine(threatdetect.FilePolicyEvent{
			Container: rec.Container, TenantID: rec.TenantID, At: rec.At, PID: rec.PID, Comm: rec.Comm,
			PolicyPath: rec.PolicyPath, Op: filePolicyOpName(rec.Op), Decision: filePolicyDecisionName(rec.Decision),
		})
	}
}

// auditDue decides, under h.mu, whether this record earns an audit row.
func (h *FilePolicyEvents) auditDue(rec FilePolicyRecord) (bool, int) {
	if h.audit == nil {
		return false, 0
	}
	k := auditSeriesKey{rec.Container, rec.PolicyPath, rec.Decision}
	s := h.series[k]
	if s == nil {
		s = &auditSeries{}
		h.series[k] = s
		s.last = rec.At
		return true, 0
	}
	if rec.At.Sub(s.last) < filePolicyAuditQuiet {
		s.suppressed++
		return false, 0
	}
	n := s.suppressed
	s.last, s.suppressed = rec.At, 0
	return true, n
}

func (h *FilePolicyEvents) writeAudit(rec FilePolicyRecord, suppressed int) {
	action := AuditFilePolicyDenyLogged
	if rec.Decision == pb.FilePolicyDecision_FILE_POLICY_DECISION_DENIED {
		action = AuditFilePolicyDenyEnforced
	}
	detail, _ := json.Marshal(map[string]any{
		"container": rec.Container, "tenant": rec.TenantID, "op": rec.Op.String(),
		"policy_path": rec.PolicyPath, "pid": rec.PID, "comm": rec.Comm, "suppressed": suppressed,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.audit.Log(ctx, &audit.AuditEntry{
		Timestamp: rec.At, Username: "_system", Action: action,
		ResourceType: "container", ResourceID: rec.Container, Detail: string(detail),
	}); err != nil {
		log.Printf("[file-policy] audit log: %v", err)
	}
}

// Subscribe returns the buffered records at or after since (none when since is
// zero), then a channel of live ones. container filters both. cancel is
// idempotent.
func (h *FilePolicyEvents) Subscribe(container string, since time.Time, buffer int) (replay []FilePolicyRecord, ch <-chan FilePolicyRecord, cancel func()) {
	if buffer <= 0 {
		buffer = filePolicySubscriberBuffer
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !since.IsZero() {
		n := len(h.ring)
		for i := 0; i < n; i++ {
			rec := h.ring[(h.ringHead+i)%n]
			if container != "" && rec.Container != container {
				continue
			}
			if rec.At.Before(since) {
				continue
			}
			replay = append(replay, rec)
		}
	}
	sub := &filePolicySubscriber{container: container, ch: make(chan FilePolicyRecord, buffer)}
	id := h.nextSub
	h.nextSub++
	h.subs[id] = sub
	return replay, sub.ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if cur, ok := h.subs[id]; ok && cur == sub {
			close(sub.ch)
			delete(h.subs, id)
		}
	}
}

func filePolicyOpName(o pb.FilePolicyOp) string {
	switch o {
	case pb.FilePolicyOp_FILE_POLICY_OP_EXEC:
		return "exec"
	case pb.FilePolicyOp_FILE_POLICY_OP_WRITE:
		return "write"
	case pb.FilePolicyOp_FILE_POLICY_OP_MMAP:
		return "mmap"
	}
	return "open"
}

func filePolicyDecisionName(d pb.FilePolicyDecision) string {
	if d == pb.FilePolicyDecision_FILE_POLICY_DECISION_DENIED {
		return "denied"
	}
	return "logged"
}
