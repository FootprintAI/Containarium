package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/pkg/core/incus"
)

const (
	// fileOpenReplayRing bounds the in-memory history behind
	// StreamFileOpenEventsRequest.since. Events are never written to the audit
	// log; this ring is the only history.
	fileOpenReplayRing = 4096
	// fileOpenSubscriberBuffer is the per-stream channel depth; a subscriber
	// that lets it fill is dropped rather than ever blocking the ring consumer.
	fileOpenSubscriberBuffer = 256

	fileOpenTelemetryOK               = "ok"
	fileOpenTelemetryNotStartedStatus = "unavailable (not started)"
	fileOpenTelemetryStoppedStatus    = "unavailable (stopped)"
)

func fileOpenTelemetryUnavailable(err error) string { return "unavailable (" + err.Error() + ")" }

// FileOpenRecord is one decoded, attributed sensitive-open event.
type FileOpenRecord struct {
	Container string
	TenantID  string
	At        time.Time
	Event     netbpf.OpenEvent
}

type fileOpenSubscriber struct {
	container string
	ch        chan FileOpenRecord
}

// FileOpenWatcher is the userspace half of the openwatch telemetry (#3906,
// #3913): it keeps the kernel's watched_cgroups map in step with the running
// tenant containers (same rules and helpers as ExecWatcher: running, non-core
// boxes with an init pid, resolved to the Incus payload cgroup), attributes
// each ring event to its container and fans it out to a bounded replay ring
// and StreamFileOpenEvents subscribers, and (when SetEngineHook wired one)
// hands it to the threat-detection engine (#3914). It owns its own kernel
// object, so a failure here never touches flow rules or exec telemetry.
// Detection only: no enforcement.
type FileOpenWatcher struct {
	procRoot   string
	cgroupRoot string
	now        func() time.Time

	mu           sync.Mutex
	status       string
	maps         execCgroupMap // nil until Start loaded the object
	wsMaps       workspaceOpenMap
	ws           *workspaceRecorder // nil: no workspace watch on this daemon (#4377)
	lost         func() uint64
	byCgroup     map[uint64]execTarget
	byName       map[string]uint64
	resolveFail  map[string]string
	nextIndex    uint32
	ring         []FileOpenRecord
	ringHead     int
	subs         map[int]*fileOpenSubscriber
	nextSub      int
	unattributed uint64
	subsDropped  uint64
	// wsFinal is the workspace counters as last read when the object was
	// freed: the trace monitor reads them after Stop (#4385).
	wsFinal *workspaceCount

	// engine is the threat-detection engine's file-open hook; nil = none.
	engine func(threatdetect.FileOpenEvent)

	watch  *netbpf.OpenWatch
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewFileOpenWatcher builds a watcher; Start loads the kernel object.
func NewFileOpenWatcher() *FileOpenWatcher {
	return &FileOpenWatcher{
		procRoot:    execProcRoot,
		cgroupRoot:  execCgroupRoot,
		now:         time.Now,
		status:      fileOpenTelemetryNotStartedStatus,
		byCgroup:    make(map[uint64]execTarget),
		byName:      make(map[string]uint64),
		resolveFail: make(map[string]string),
		subs:        make(map[int]*fileOpenSubscriber),
	}
}

// SetEngineHook wires the threat-detection engine's file-open consumer
// (Engine.OnFileOpen, #3914). Call it before Start; nil leaves the telemetry
// stream-only.
func (w *FileOpenWatcher) SetEngineHook(fn func(threatdetect.FileOpenEvent)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.engine = fn
}

// Start loads the openwatch object from the same operator value the enforcer
// resolves (netbpf.ResolveOpenWatch: embedded, or the sibling of the netpolicy
// object path), seeds the default sensitive set,
// attaches fentry and starts the ring consumer. On any failure the status
// becomes `unavailable (<reason>)` and the error is returned; the caller logs
// it and keeps everything else running.
func (w *FileOpenWatcher) Start(ctx context.Context, objValue string) error {
	watch, err := netbpf.ResolveOpenWatch(objValue)
	if err != nil {
		w.setStatus(fileOpenTelemetryUnavailable(err))
		return err
	}
	for i, s := range netbpf.DefaultSensitiveNames {
		if err := watch.AddSensitive(s.Parent, s.Name, uint32(i)); err != nil { // #nosec G115 -- a handful of defaults
			_ = watch.Close()
			w.setStatus(fileOpenTelemetryUnavailable(err))
			return err
		}
	}
	if err := watch.Attach(); err != nil {
		_ = watch.Close()
		w.setStatus(fileOpenTelemetryUnavailable(err))
		return err
	}
	rd, err := watch.NewOpenReader()
	if err != nil {
		_ = watch.Close()
		w.setStatus(fileOpenTelemetryUnavailable(err))
		return err
	}
	cctx, cancel := context.WithCancel(ctx)
	w.mu.Lock()
	ws := w.ws
	w.mu.Unlock()
	// The workspace ring is optional: without it the sensitive watch runs on.
	var wsRd *ringbuf.Reader
	if ws != nil {
		if wsRd, err = watch.NewWorkspaceReader(); err != nil {
			log.Printf("[file-open-telemetry] %v; workspace opens are not recorded", err)
			wsRd = nil
		}
	}
	w.mu.Lock()
	w.watch = watch
	w.maps = watch
	w.lost = watch.Lost
	w.cancel = cancel
	w.status = fileOpenTelemetryOK
	if wsRd != nil {
		w.wsMaps = watch
		ws.stats = watch.WorkspaceStats
		w.wsFinal = nil
	}
	w.mu.Unlock()

	w.wg.Add(1)
	go w.consume(cctx, rd)
	if wsRd != nil {
		w.wg.Add(1)
		go w.runWorkspace(cctx, wsRd)
	}
	return nil
}

type fileOpenRingReader interface {
	ReadInto(rec *ringbuf.Record) error
	SetDeadline(t time.Time)
	AvailableBytes() int
	Close() error
}

// consume runs the ring consumer until ctx ends or the reader fails. A
// consumer that exits while the watcher is meant to be running is a blind
// spot, so the status flips to unavailable and every open stream is ended.
func (w *FileOpenWatcher) consume(ctx context.Context, rd fileOpenRingReader) {
	defer w.wg.Done()
	// Close only after the loop returned: cilium/ebpf's AvailableBytes is
	// unlocked and Close unmaps the ring.
	defer func() { _ = rd.Close() }()
	var last error
	netbpf.ConsumeOpenEvents(ctx, rd, w, func(err error) {
		log.Printf("[file-open-telemetry] ring: %v", err)
		last = err
	})
	if ctx.Err() != nil {
		return // Stop owns the status
	}
	reason := errors.New("ring consumer exited")
	if last != nil {
		reason = fmt.Errorf("ring consumer exited: %w", last)
	}
	log.Printf("[file-open-telemetry] %v; file-open telemetry is unavailable until the daemon restarts", reason)
	w.mu.Lock()
	w.status = fileOpenTelemetryUnavailable(reason)
	w.closeSubscribersLocked()
	w.mu.Unlock()
}

// Stop ends the consumer, detaches the hook and frees the object, ends every
// open stream (after the status has left "ok") and forgets the attribution
// tables so a later Start re-registers every box.
func (w *FileOpenWatcher) Stop() {
	w.mu.Lock()
	cancel, watch := w.cancel, w.watch
	w.cancel, w.watch, w.maps, w.lost, w.wsMaps = nil, nil, nil, nil, nil
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	w.wg.Wait()
	if watch != nil {
		// Detached first, so the counts read next are final.
		if err := watch.Detach(); err != nil {
			log.Printf("[file-open-telemetry] detach: %v", err)
		}
	}
	w.mu.Lock()
	if w.ws != nil && w.ws.stats != nil {
		// Read the counters one last time and keep them: the trace monitor
		// takes its last reading after the watchers stop. The object is
		// freed only after its stats are unset, under w.mu, where
		// workspaceCounters reads them.
		_, lost, unresolved, err := w.ws.stats()
		w.wsFinal = &workspaceCount{lost: lost, unresolved: unresolved, err: err}
		w.ws.flushMu.Lock()
		w.ws.stats = nil
		w.ws.flushMu.Unlock()
	}
	w.mu.Unlock()
	if watch != nil {
		if err := watch.Close(); err != nil {
			log.Printf("[file-open-telemetry] close: %v", err)
		}
	}
	w.mu.Lock()
	if watch != nil || w.status == fileOpenTelemetryOK {
		w.status = fileOpenTelemetryStoppedStatus
	}
	w.closeSubscribersLocked()
	w.byCgroup = make(map[uint64]execTarget)
	w.byName = make(map[string]uint64)
	w.resolveFail = make(map[string]string)
	if w.ws != nil {
		// A new object starts with no prefixes and zeroed counters.
		w.ws.index = make(map[string]uint32)
		w.ws.applied = make(map[string]string)
		w.ws.flushMu.Lock()
		w.ws.lastLost, w.ws.lastUnresolved = 0, 0
		w.ws.flushMu.Unlock()
	}
	w.mu.Unlock()
}

func (w *FileOpenWatcher) closeSubscribersLocked() {
	for id, s := range w.subs {
		close(s.ch)
		delete(w.subs, id)
	}
}

func (w *FileOpenWatcher) setStatus(s string) {
	w.mu.Lock()
	w.status = s
	w.mu.Unlock()
}

// Status is "ok" or "unavailable (<reason>)".
func (w *FileOpenWatcher) Status() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

// Running reports whether the object is attached and events can flow.
func (w *FileOpenWatcher) Running() bool { return w.Status() == fileOpenTelemetryOK }

// Lost is the kernel's count of sensitive opens dropped because the ring was
// full; 0 before Start.
func (w *FileOpenWatcher) Lost() int64 {
	w.mu.Lock()
	fn := w.lost
	w.mu.Unlock()
	if fn == nil {
		return 0
	}
	v := fn()
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// Unattributed counts ring events whose cgroup id matched no registered
// container; they are dropped, never guessed.
func (w *FileOpenWatcher) Unattributed() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.unattributed
}

// SubscribersDropped counts stream subscribers disconnected for not keeping up.
func (w *FileOpenWatcher) SubscribersDropped() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.subsDropped
}

func (w *FileOpenWatcher) lookup(cgroupID uint64) (execTarget, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.byCgroup[cgroupID]
	return t, ok
}

func (w *FileOpenWatcher) watchedCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.byName)
}

// Reconcile converges watched_cgroups with the running tenant containers, with
// the same rules as ExecWatcher.Reconcile (core-role containers are never
// registered; the cgroup id is the Incus payload root's inode). The /proc
// reads and kernel map writes run OUTSIDE w.mu so a pass over many containers
// cannot stall the ring consumer; removals are applied before additions so a
// reused cgroup inode never has a stopped box's removal delete a new box's
// entry. A no-op before Start.
func (w *FileOpenWatcher) Reconcile(containers []incus.ContainerInfo) {
	w.mu.Lock()
	maps := w.maps
	w.mu.Unlock()
	if maps == nil {
		return
	}

	desired := make(map[string]execDesired, len(containers))
	failed := make(map[string]string)
	for _, c := range containers {
		if c.Role != "" || !strings.EqualFold(c.State, "running") || c.Pid <= 0 {
			continue
		}
		tenant := resolveTenant(c.Tenant, c.Labels[cloudOrgIDLabel], c.Name)
		if tenant == "" {
			continue
		}
		id, err := cgroupIDForPID(w.procRoot, w.cgroupRoot, c.Pid)
		if err != nil {
			failed[c.Name] = err.Error()
			continue
		}
		desired[c.Name] = execDesired{id: id, tenant: tenant}
	}

	type change struct {
		name string
		id   uint64
		idx  uint32
	}
	var toRemove, toAdd []change
	w.mu.Lock()
	for name, msg := range failed {
		if w.resolveFail[name] != msg {
			log.Printf("[file-open-telemetry] %q: cannot resolve cgroup id: %s (opens not watched until it resolves)", name, msg)
			w.resolveFail[name] = msg
		}
	}
	for name := range w.resolveFail {
		if _, stillFailing := failed[name]; !stillFailing {
			delete(w.resolveFail, name)
		}
	}
	for name, cur := range w.byName {
		d, want := desired[name]
		if !want || d.id != cur {
			toRemove = append(toRemove, change{name: name, id: cur})
			delete(w.byName, name)
			delete(w.byCgroup, cur)
			if w.ws != nil {
				// UnwatchCgroup drops the workspace watch with the box.
				delete(w.ws.applied, name)
				delete(w.ws.index, name)
			}
		}
	}
	for name, d := range desired {
		if cur, ok := w.byName[name]; ok && cur == d.id {
			if t := w.byCgroup[d.id]; t.TenantID != d.tenant {
				t.TenantID = d.tenant
				w.byCgroup[d.id] = t
			}
			continue
		}
		w.nextIndex++
		toAdd = append(toAdd, change{name: name, id: d.id, idx: w.nextIndex})
	}
	w.mu.Unlock()

	for _, r := range toRemove {
		if err := maps.UnwatchCgroup(r.id); err != nil {
			log.Printf("[file-open-telemetry] %q: unwatch cgroup %d: %v", r.name, r.id, err)
		}
	}
	var added []change
	for _, a := range toAdd {
		if err := maps.WatchCgroup(a.id, a.idx); err != nil {
			log.Printf("[file-open-telemetry] %q: watch cgroup %d: %v", a.name, a.id, err)
			continue
		}
		added = append(added, a)
	}

	w.mu.Lock()
	for _, a := range added {
		d := desired[a.name]
		w.byName[a.name] = a.id
		w.byCgroup[a.id] = execTarget{Container: a.name, TenantID: d.tenant}
		if w.ws != nil {
			w.ws.index[a.name] = a.idx
		}
	}
	w.mu.Unlock()

	w.reconcileWorkspace()
}

// OnOpenEvent implements netbpf.OpenEventSink: attribute the kernel record to
// its container, append it to the replay ring and fan it out to subscribers
// without ever blocking (a full subscriber is dropped). Runs on the ring
// consumer goroutine.
func (w *FileOpenWatcher) OnOpenEvent(_ context.Context, ev netbpf.OpenEvent) {
	w.mu.Lock()
	target, ok := w.byCgroup[ev.CgroupID]
	if !ok {
		w.unattributed++
		w.mu.Unlock()
		return
	}
	rec := FileOpenRecord{Container: target.Container, TenantID: target.TenantID, At: w.now(), Event: ev}
	if len(w.ring) < fileOpenReplayRing {
		w.ring = append(w.ring, rec)
	} else {
		w.ring[w.ringHead] = rec
		w.ringHead = (w.ringHead + 1) % fileOpenReplayRing
	}
	for id, s := range w.subs {
		if s.container != "" && s.container != rec.Container {
			continue
		}
		select {
		case s.ch <- rec:
		default:
			close(s.ch)
			delete(w.subs, id)
			w.subsDropped++
		}
	}
	engine := w.engine
	w.mu.Unlock()

	// The engine can write a finding to a database, so it runs off the lock
	// (like the exec watcher): a slow store must not stall Reconcile or the
	// stream's subscribers.
	if engine != nil {
		engine(threatdetect.FileOpenEvent{
			Container: rec.Container, TenantID: rec.TenantID, At: rec.At,
			PID: ev.HostPID, UID: ev.UID, Comm: ev.Comm, Name: ev.Name, Parent: ev.Parent,
			Access: ev.Access().String(),
		})
	}
}

// replayLocked returns the ring's events for container (all when empty) newer
// than since ago, oldest first. since <= 0 replays nothing.
func (w *FileOpenWatcher) replayLocked(container string, since time.Duration) []FileOpenRecord {
	if since <= 0 || len(w.ring) == 0 {
		return nil
	}
	cutoff := w.now().Add(-since)
	var out []FileOpenRecord
	n := len(w.ring)
	for i := 0; i < n; i++ {
		rec := w.ring[(w.ringHead+i)%n]
		if rec.At.Before(cutoff) {
			continue
		}
		if container != "" && rec.Container != container {
			continue
		}
		out = append(out, rec)
	}
	return out
}

// Subscribe registers a stream subscriber: the replay for the last `since`
// (taken under the same lock as the registration, so nothing is missed or
// duplicated at the seam), the live channel, and a cancel that unregisters.
// buffer <= 0 means fileOpenSubscriberBuffer and is never smaller than the
// replay. The channel is closed when the subscriber falls behind, and on Stop
// or a consumer failure.
func (w *FileOpenWatcher) Subscribe(container string, since time.Duration, buffer int) (replay []FileOpenRecord, ch <-chan FileOpenRecord, cancel func()) {
	if buffer <= 0 {
		buffer = fileOpenSubscriberBuffer
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	replay = w.replayLocked(container, since)
	if len(replay) > buffer {
		buffer = len(replay)
	}
	id := w.nextSub
	w.nextSub++
	s := &fileOpenSubscriber{container: container, ch: make(chan FileOpenRecord, buffer)}
	w.subs[id] = s
	cancel = func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if cur, ok := w.subs[id]; ok && cur == s {
			delete(w.subs, id)
			close(s.ch)
		}
	}
	return replay, s.ch, cancel
}
