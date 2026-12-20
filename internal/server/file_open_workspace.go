package server

import (
	"context"
	"log"
	"math"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The workspace watch (#4377): every open under a box's watched prefix is
// recorded as a trace FILE_OPEN record. The kernel half is
// netbpf.OpenWatch.WatchWorkspace; this is the daemon half. It keeps the
// kernel's per-box prefixes in step with the operator's switch on each
// reconcile, attributes each record to its box from the daemon's own table
// (never from anything the box reports), merges repeated opens in
// trace.OpenAggregator, and stores the closed records. A record carries no
// session and is UNATTRIBUTED, unless its box is in one-session mode: then
// the exec trace recorder ties it to the session and prompt of the process
// that opened the file (#4383), when the record closes.

const (
	// workspaceFlushInterval is how often closed records are written.
	workspaceFlushInterval = 5 * time.Second
	// workspaceStoreTimeout bounds one store write.
	workspaceStoreTimeout = 10 * time.Second
	// workspaceRetryMax bounds the records held after a failed write, over all
	// boxes; past it the boxes holding the most lose their oldest first, so
	// one busy box cannot push out another's records (#4490). Dropped records
	// are counted.
	workspaceRetryMax = 65536
	// workspaceIdentityRetry is how long a mount whose identity check could
	// not be made waits before the next try (#4377).
	workspaceIdentityRetry = 10 * time.Second
	// workspaceIdentityMax bounds the mounts remembered across boxes. Past
	// it a new mount is not checked, and its box reports not checked.
	workspaceIdentityMax = 4096
)

// workspaceOpenMap is the workspace half of the openwatch object's maps.
type workspaceOpenMap interface {
	WatchWorkspace(cgroupID uint64, index uint32, prefix string) error
	UnwatchWorkspace(cgroupID uint64) error
}

// WorkspaceWatchSource says which boxes have the workspace watch on: box name
// to watched prefix. An error leaves the kernel's watches as they are.
type WorkspaceWatchSource interface {
	WorkspaceWatches(ctx context.Context) (map[string]string, error)
}

// traceInserter stores trace records; *trace.Store implements it.
type traceInserter interface {
	Insert(ctx context.Context, events []*pb.TraceEvent) error
}

// workspaceAttributor ties a closed record to a session and prompt, for the
// boxes it follows; *ExecTraceRecorder implements it. NoteOpen is shown
// every open as it is seen, so the opener's lineage is taken then.
type workspaceAttributor interface {
	NoteOpen(ev *pb.TraceEvent)
	AttributeOpen(ev *pb.TraceEvent) bool
}

// workspaceRecorder is the FileOpenWatcher's workspace state.
type workspaceRecorder struct {
	source WorkspaceWatchSource
	attr   workspaceAttributor // nil = no record is tied to a session
	sink   traceInserter
	agg    *trace.OpenAggregator
	stats  func() (emitted, lost, unresolved uint64, err error)
	// checkIdentity runs the file policy's identity check on one open file
	// (#4377 Q6); workspaceFileIdentity unless a test replaces it.
	checkIdentity func(procRoot string, pid uint32, path string, dev uint32, ino uint64) pb.TraceFileIdentityStatus
	bootNow       func() (int64, error)
	hz            uint64

	// Guarded by FileOpenWatcher.mu.
	index        map[string]uint32 // box -> its watched_cgroups index
	applied      map[string]string // box -> prefix written to the kernel
	unattributed uint64
	sourceErr    string
	identities   map[identityKey]identityState
	// identitySkipped: boxes with a mount left unchecked at the bound.
	identitySkipped map[string]bool

	// Touched only by flushWorkspace, under flushMu.
	flushMu                  sync.Mutex
	lastLost, lastUnresolved uint64
	statsErr                 string
	retry                    map[string][]*pb.TraceEvent // box -> records a failed write left, oldest first
	storeDropped             uint64
	storeRejected            uint64
	// losses is where records the retry bound dropped are noted, to be
	// stored as box gaps (#4385); nil until SetWorkspaceBoxLosses.
	losses boxLossNoter
}

// SetWorkspaceBoxLosses makes records the retry bound drops box gaps. Call it
// after SetWorkspaceRecording and before Start.
func (w *FileOpenWatcher) SetWorkspaceBoxLosses(l boxLossNoter) {
	w.mu.Lock()
	ws := w.ws
	w.mu.Unlock()
	if ws == nil {
		return
	}
	ws.flushMu.Lock()
	ws.losses = l
	ws.flushMu.Unlock()
}

// SetWorkspaceRecording turns the workspace watch on for this daemon: source
// is the per-box switch, sink the trace store. Call it before Start. Without
// it no box is workspace-watched, whatever its switch says: there would be
// nowhere to keep the records.
func (w *FileOpenWatcher) SetWorkspaceRecording(source WorkspaceWatchSource, sink traceInserter) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if source == nil || sink == nil {
		w.ws = nil
		return
	}
	w.ws = &workspaceRecorder{
		source: source, sink: sink,
		agg:     trace.NewOpenAggregator(trace.FileOpenWindow, 0),
		bootNow: bootClockNS, hz: userTickHZ(),
		index: make(map[string]uint32), applied: make(map[string]string),
		checkIdentity: workspaceFileIdentity,
		identities:    make(map[identityKey]identityState), identitySkipped: make(map[string]bool),
	}
}

// identityKey is one mount a box's workspace records came through, named by
// the kernel's mount id and superblock device.
type identityKey struct {
	box     string
	mountID uint32
	dev     uint32
}

// identityState is a mount's identity check result. A result is kept; a
// check that could not be made is tried again at retryAt.
type identityState struct {
	status  pb.TraceFileIdentityStatus
	retryAt time.Time
}

// workspaceIdentity is the file identity status of the mount ev came
// through, checking it when it is not known yet. The check runs outside w.mu.
func (w *FileOpenWatcher) workspaceIdentity(ws *workspaceRecorder, box string, ev netbpf.WorkspaceOpenEvent, now time.Time) pb.TraceFileIdentityStatus {
	k := identityKey{box: box, mountID: ev.MountID, dev: ev.Dev}
	w.mu.Lock()
	st, ok := ws.identities[k]
	if ok && (st.status != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED || now.Before(st.retryAt)) {
		w.mu.Unlock()
		return st.status
	}
	if !ok && len(ws.identities) >= workspaceIdentityMax {
		ws.identitySkipped[box] = true
		w.mu.Unlock()
		return pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED
	}
	procRoot := w.procRoot
	w.mu.Unlock()
	got := ws.checkIdentity(procRoot, ev.HostPID, ev.Path, ev.Dev, ev.Inode)
	w.mu.Lock()
	ws.identities[k] = identityState{status: got, retryAt: now.Add(workspaceIdentityRetry)}
	w.mu.Unlock()
	return got
}

// WorkspaceFileIdentity says whether box's workspace records name each file
// by device and inode (#4377 Q6): NOT_COVERED when the check failed for any
// mount its records came through since the daemon started, COVERED when it
// passed for every one, NOT_CHECKED otherwise. UNSPECIFIED when this daemon
// records no workspace opens.
func (w *FileOpenWatcher) WorkspaceFileIdentity(box string) pb.TraceFileIdentityStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ws == nil {
		return pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_UNSPECIFIED
	}
	covered, pending := false, w.ws.identitySkipped[box]
	for k, st := range w.ws.identities {
		if k.box != box {
			continue
		}
		switch st.status {
		case pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED:
			return st.status
		case pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED:
			covered = true
		default:
			pending = true
		}
	}
	if covered && !pending {
		return pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED
	}
	return pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED
}

// forgetIdentitiesLocked drops the checks of boxes no longer watched.
// Caller holds w.mu.
func (ws *workspaceRecorder) forgetIdentitiesLocked(watched func(box string) bool) {
	for k := range ws.identities {
		if !watched(k.box) {
			delete(ws.identities, k)
		}
	}
	for box := range ws.identitySkipped {
		if !watched(box) {
			delete(ws.identitySkipped, box)
		}
	}
}

// workspaceFileIdentity runs the file policy's identity check (#4055) on the
// file an open named, as the opener sees it: COVERED when the file system
// reports the device its mount has, NOT_COVERED when it reports another (an
// overlay across file systems, a btrfs subvolume). It claims neither unless
// the file it reached is a regular file with the inode and mount device the
// kernel recorded: a directory's device says nothing about its files on an
// overlay, and a file renamed or replaced since is another file.
func workspaceFileIdentity(procRoot string, pid uint32, path string, dev uint32, ino uint64) pb.TraceFileIdentityStatus {
	const notChecked = pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED
	f, err := openPathInBox(procRoot, int64(pid), path)
	if err != nil {
		return notChecked
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return notChecked
	}
	mountinfo := filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "mountinfo")
	id, err := netbpf.FileIdentityOf(int(f.Fd()), mountinfo) // #nosec G115 -- an open descriptor
	if err != nil || id.MountErr != nil || id.Ino != ino || id.MountDev != dev {
		return notChecked
	}
	switch id.Match() {
	case netbpf.FileMatchable:
		return pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED
	case netbpf.FileNotMatchable:
		return pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED
	}
	return notChecked
}

// SetWorkspaceAttribution makes closed records of the boxes a follows carry
// their session and prompt. Call it after SetWorkspaceRecording and before
// Start.
func (w *FileOpenWatcher) SetWorkspaceAttribution(a workspaceAttributor) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ws != nil {
		w.ws.attr = a
	}
}

// attribute ties each newly closed record to its session where it can.
func (ws *workspaceRecorder) attribute(records []*pb.TraceEvent) []*pb.TraceEvent {
	if ws.attr != nil {
		for _, ev := range records {
			ws.attr.AttributeOpen(ev)
		}
	}
	return records
}

// WorkspaceUnattributed counts workspace records whose cgroup matched no box;
// they are dropped, never guessed.
func (w *FileOpenWatcher) WorkspaceUnattributed() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ws == nil {
		return 0
	}
	return w.ws.unattributed
}

// WorkspaceLost returns the kernel's workspace counters since the object
// loaded: records lost to a full ring, and opens whose path could not be
// resolved. 0 while nothing is loaded.
func (w *FileOpenWatcher) WorkspaceLost() (lost, unresolved int64) {
	w.mu.Lock()
	var stats func() (uint64, uint64, uint64, error)
	if w.ws != nil {
		stats = w.ws.stats
	}
	w.mu.Unlock()
	if stats == nil {
		return 0, 0
	}
	_, l, u, err := stats()
	if err != nil {
		return 0, 0
	}
	return clampInt64(l), clampInt64(u)
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// reconcileWorkspace converges the kernel's workspace prefixes with the
// switch, for the boxes Reconcile is watching. Map writes run outside w.mu.
func (w *FileOpenWatcher) reconcileWorkspace() {
	w.mu.Lock()
	ws, maps := w.ws, w.wsMaps
	w.mu.Unlock()
	if ws == nil || maps == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), workspaceStoreTimeout)
	want, err := ws.source.WorkspaceWatches(ctx)
	cancel()

	type change struct {
		name, prefix string
		id           uint64
		idx          uint32
	}
	var changes []change
	w.mu.Lock()
	if err != nil {
		if msg := err.Error(); ws.sourceErr != msg {
			log.Printf("[file-open-telemetry] read workspace watches: %v (watches left as they are)", err)
			ws.sourceErr = msg
		}
		w.mu.Unlock()
		return
	}
	ws.sourceErr = ""
	for name, id := range w.byName {
		if p := want[name]; p != ws.applied[name] {
			changes = append(changes, change{name: name, prefix: p, id: id, idx: ws.index[name]})
		}
	}
	ws.forgetIdentitiesLocked(func(box string) bool {
		_, running := w.byName[box]
		return running && want[box] != ""
	})
	w.mu.Unlock()

	for _, c := range changes {
		var err error
		if c.prefix == "" {
			err = maps.UnwatchWorkspace(c.id)
		} else {
			err = maps.WatchWorkspace(c.id, c.idx, c.prefix)
		}
		if err != nil {
			log.Printf("[file-open-telemetry] %q: workspace watch %q: %v", c.name, c.prefix, err)
			continue
		}
		w.mu.Lock()
		// Skip a box Reconcile removed or re-added meanwhile.
		if w.byName[c.name] == c.id {
			if c.prefix == "" {
				delete(ws.applied, c.name)
			} else {
				ws.applied[c.name] = c.prefix
			}
		}
		w.mu.Unlock()
	}
}

// onWorkspaceOpen attributes one kernel record to its box and adds it to the
// merge window. Runs on the workspace ring consumer.
func (w *FileOpenWatcher) onWorkspaceOpen(ev netbpf.WorkspaceOpenEvent) {
	w.mu.Lock()
	ws := w.ws
	target, ok := w.byCgroup[ev.CgroupID]
	if ws != nil && !ok {
		ws.unattributed++
	}
	w.mu.Unlock()
	if ws == nil || !ok {
		return
	}
	now := w.now()
	rec := ws.traceEvent(target, ev, now)
	rec.File.Status = w.workspaceIdentity(ws, target.Container, ev, now)
	if ws.attr != nil {
		ws.attr.NoteOpen(rec)
	}
	if err := ws.agg.Add(rec); err != nil {
		log.Printf("[file-open-telemetry] workspace record for %q: %v", target.Container, err)
	}
}

// traceEvent converts a kernel record. Times move from the boot clock to the
// wall clock through one reading of each; the opener's start time becomes
// /proc/<pid>/stat ticks, so (pid, start_ticks) names one process.
func (ws *workspaceRecorder) traceEvent(target execTarget, ev netbpf.WorkspaceOpenEvent, now time.Time) *pb.TraceEvent {
	at := now
	if boot, err := ws.bootNow(); err == nil {
		at = now.Add(-time.Duration(boot - int64(ev.BootNS))) // #nosec G115 -- boot clock ns fit int64 for centuries
	}
	return &pb.TraceEvent{
		ContainerName: target.Container,
		TenantId:      target.TenantID,
		Process: &pb.TraceProcess{
			HostPid: ev.HostPID, HostPpid: ev.PPID, Comm: ev.Comm,
			StartTicks: uint64(bootTicksOf(int64(ev.StartBootNS), ws.hz)), // #nosec G115 -- as above
		},
		CgroupId:    ev.CgroupID,
		Source:      pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF,
		Type:        pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN,
		Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED,
		OccurredAt:  timestamppb.New(at),
		Path:        ev.Path,
		AccessMode:  traceAccessMode(ev.Access()),
		File:        &pb.TraceFileIdentity{MountId: ev.MountID, Device: ev.Device(), Inode: ev.Inode},
	}
}

func traceAccessMode(a netbpf.OpenAccess) pb.TraceAccessMode {
	switch a {
	case netbpf.OpenAccessRead:
		return pb.TraceAccessMode_TRACE_ACCESS_MODE_READ
	case netbpf.OpenAccessWrite:
		return pb.TraceAccessMode_TRACE_ACCESS_MODE_WRITE
	case netbpf.OpenAccessReadWrite:
		return pb.TraceAccessMode_TRACE_ACCESS_MODE_READ_WRITE
	}
	return pb.TraceAccessMode_TRACE_ACCESS_MODE_UNSPECIFIED
}

// flushWorkspace writes the records whose window ended. The kernel counters
// are read first: if either the ring-full or the unresolved-path count grew,
// every record still held covers a period with missing opens and is marked
// incomplete. A counter that cannot be read counts as a loss.
func (w *FileOpenWatcher) flushWorkspace(ctx context.Context) {
	w.mu.Lock()
	ws := w.ws
	w.mu.Unlock()
	if ws == nil {
		return
	}
	ws.flushMu.Lock()
	defer ws.flushMu.Unlock()
	now := w.now()
	ws.noteLossLocked()
	ws.storeLocked(ctx, ws.attribute(ws.agg.Drain(now)))
}

func (ws *workspaceRecorder) noteLossLocked() {
	if ws.stats == nil {
		return
	}
	_, lost, unresolved, err := ws.stats()
	if err != nil {
		if msg := err.Error(); ws.statsErr != msg {
			log.Printf("[file-open-telemetry] read workspace counters: %v (records marked incomplete)", err)
			ws.statsErr = msg
		}
		ws.agg.MarkLost()
		return
	}
	ws.statsErr = ""
	if lost != ws.lastLost || unresolved != ws.lastUnresolved {
		ws.agg.MarkLost()
		ws.lastLost, ws.lastUnresolved = lost, unresolved
	}
}

// storeLocked writes records with those a failed write left. A record the
// store cannot take is dropped and noted as a gap of its box rather than
// rejecting the others (#4490). When the write fails, each box is written on
// its own, so a box whose records the database refuses holds back only its
// own; the boxes still failing are held for the next flush.
func (ws *workspaceRecorder) storeLocked(ctx context.Context, records []*pb.TraceEvent) {
	held := ws.retry
	ws.retry = nil
	if held == nil {
		held = make(map[string][]*pb.TraceEvent)
	}
	now := time.Now()
	var rejected []*pb.TraceEvent
	var firstErr error
	for _, ev := range records {
		if err := trace.Storable(ev, now); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			rejected = append(rejected, ev)
			continue
		}
		box := ev.GetContainerName()
		held[box] = append(held[box], ev)
	}
	if len(rejected) > 0 {
		ws.noteLostLocked(rejected)
		ws.storeRejected += uint64(len(rejected))
		log.Printf("[file-open-telemetry] trace store cannot take %d workspace records, dropped (%d in total): %v", len(rejected), ws.storeRejected, firstErr)
	}
	if len(held) == 0 {
		return
	}
	boxes := make([]string, 0, len(held))
	var batch []*pb.TraceEvent
	for box := range held {
		boxes = append(boxes, box)
	}
	sort.Strings(boxes)
	for _, box := range boxes {
		batch = append(batch, held[box]...)
	}
	// One deadline for the whole write: a store that hangs is not waited on
	// once per box.
	sctx, cancel := context.WithTimeout(ctx, workspaceStoreTimeout)
	defer cancel()
	err := ws.sink.Insert(sctx, batch)
	if err == nil {
		return
	}
	failed := held
	if len(boxes) > 1 {
		failed = make(map[string][]*pb.TraceEvent)
		for _, box := range boxes {
			if berr := ws.sink.Insert(sctx, held[box]); berr != nil {
				failed[box] = held[box]
				err = berr
			}
		}
		if len(failed) == 0 {
			return
		}
	}
	ws.keepLocked(failed, err)
}

// keepLocked holds the records of a failed write for the next flush. Past
// workspaceRetryMax the boxes holding the most lose their oldest records
// until every box is within an even share of the bound.
func (ws *workspaceRecorder) keepLocked(failed map[string][]*pb.TraceEvent, err error) {
	counts := make(map[string]int, len(failed))
	total := 0
	for box, evs := range failed {
		counts[box] = len(evs)
		total += len(evs)
	}
	if over := total - workspaceRetryMax; over > 0 {
		var dropped []*pb.TraceEvent
		for box, n := range fairDrops(counts, over) {
			// Records arrive in no time order (the merge window drains a
			// map): drop by time, not by position.
			evs := failed[box]
			sort.SliceStable(evs, func(i, j int) bool {
				return evs[i].GetOccurredAt().AsTime().Before(evs[j].GetOccurredAt().AsTime())
			})
			dropped = append(dropped, evs[:n]...)
			failed[box] = failed[box][n:]
			if len(failed[box]) == 0 {
				delete(failed, box)
			}
		}
		ws.noteLostLocked(dropped)
		ws.storeDropped += uint64(over)
		total -= over
		log.Printf("[file-open-telemetry] trace store failing: dropped %d workspace records (%d in total)", over, ws.storeDropped)
	}
	log.Printf("[file-open-telemetry] store %d workspace records: %v (retrying)", total, err)
	ws.retry = failed
}

// noteLostLocked notes records dropped before they were stored as gaps of
// their boxes (#4385).
func (ws *workspaceRecorder) noteLostLocked(dropped []*pb.TraceEvent) {
	noteDropped(func(box string, reason pb.TraceGapReason, sources []pb.TraceCoverageSource, n uint64, from, to time.Time) {
		if ws.losses == nil || !ws.losses.Note(box, reason, sources, n, from, to) {
			log.Printf("[file-open-telemetry] %q: %d workspace records dropped not recorded as a trace gap", box, n)
		}
	}, dropped)
}

// fairDrops says how many records each box drops so that over records go in
// all, taken from the boxes holding the most: the largest are cut down to the
// next largest, and so on, and what remains is spread evenly over the boxes
// at the top. over must be less than the sum of counts.
func fairDrops(counts map[string]int, over int) map[string]int {
	boxes := make([]string, 0, len(counts))
	for box := range counts {
		boxes = append(boxes, box)
	}
	sort.Slice(boxes, func(i, j int) bool {
		if counts[boxes[i]] != counts[boxes[j]] {
			return counts[boxes[i]] > counts[boxes[j]]
		}
		return boxes[i] < boxes[j]
	})
	left := make(map[string]int, len(counts))
	for box, n := range counts {
		left[box] = n
	}
	top := 1 // boxes[:top] all hold left[boxes[0]]
	for over > 0 && len(boxes) > 0 {
		level := left[boxes[0]]
		for top < len(boxes) && left[boxes[top]] == level {
			top++
		}
		next := 0
		if top < len(boxes) {
			next = left[boxes[top]]
		}
		if cut := (level - next) * top; cut <= over {
			for _, box := range boxes[:top] {
				left[box] = next
			}
			over -= cut
			continue
		}
		per, extra := over/top, over%top
		for i, box := range boxes[:top] {
			d := per
			if i < extra {
				d++
			}
			left[box] -= d
		}
		over = 0
	}
	drops := make(map[string]int)
	for box, n := range counts {
		if d := n - left[box]; d > 0 {
			drops[box] = d
		}
	}
	return drops
}

// runWorkspace consumes the workspace ring and flushes on a timer until ctx
// ends, then flushes every held record once more.
func (w *FileOpenWatcher) runWorkspace(ctx context.Context, rd fileOpenRingReader) {
	defer w.wg.Done()
	done := make(chan struct{})
	go func() {
		defer close(done)
		netbpf.ConsumeWorkspaceOpenEvents(ctx, rd, 0, w.onWorkspaceOpen, func(err error) {
			log.Printf("[file-open-telemetry] workspace ring: %v", err)
		})
	}()
	tick := time.NewTicker(workspaceFlushInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			<-done
			_ = rd.Close()
			w.flushAllWorkspace()
			return
		case <-done:
			// The consumer failed: keep what was merged, stop recording.
			_ = rd.Close()
			log.Printf("[file-open-telemetry] workspace ring consumer exited; workspace opens are not recorded until the daemon restarts")
			w.flushAllWorkspace()
			return
		case <-tick.C:
			w.flushWorkspace(ctx)
		}
	}
}

// flushAllWorkspace closes and writes every record, as on shutdown.
func (w *FileOpenWatcher) flushAllWorkspace() {
	w.mu.Lock()
	ws := w.ws
	w.mu.Unlock()
	if ws == nil {
		return
	}
	ws.flushMu.Lock()
	defer ws.flushMu.Unlock()
	ws.noteLossLocked()
	ws.storeLocked(context.Background(), ws.attribute(ws.agg.Flush()))
}
