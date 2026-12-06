package netbpf

import (
	"context"
	"encoding/binary"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

// encodeDecision builds the bytes of struct decision in fmodret.bpf.c.
func encodeDecision(d FileDecision) []byte {
	b := make([]byte, fileDecisionSize)
	binary.NativeEndian.PutUint32(b[0:], d.PID)
	binary.NativeEndian.PutUint32(b[4:], d.Hook)
	var den uint32
	if d.Denied {
		den = 1
	}
	binary.NativeEndian.PutUint32(b[8:], den)
	binary.NativeEndian.PutUint32(b[12:], d.Dev)
	binary.NativeEndian.PutUint64(b[16:], d.Ino)
	binary.NativeEndian.PutUint64(b[24:], d.CgroupID)
	copy(b[32:], d.Comm)
	return b
}

func TestParseFileDecision(t *testing.T) {
	want := FileDecision{PID: 4242, Hook: FileHookExec, Denied: true, Dev: 7, Ino: 99, CgroupID: 1234, Comm: "cat"}
	got, err := ParseFileDecision(encodeDecision(want))
	if err != nil || got != want {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	logged, err := ParseFileDecision(encodeDecision(FileDecision{Hook: FileHookOpen}))
	if err != nil || logged.Denied || logged.Hook != FileHookOpen {
		t.Fatalf("logged decision = %+v, %v", logged, err)
	}
	if _, err := ParseFileDecision(make([]byte, fileDecisionSize-1)); err == nil {
		t.Error("a short sample was accepted")
	}
	// comm fills all 16 bytes with no NUL: the decoder must not run past it.
	full := encodeDecision(FileDecision{})
	for i := 32; i < 48; i++ {
		full[i] = 'x'
	}
	if d, err := ParseFileDecision(full); err != nil || len(d.Comm) != 16 {
		t.Fatalf("unterminated comm: %q, %v", d.Comm, err)
	}
}

type fakeDecisionRing struct {
	mu      sync.Mutex
	samples [][]byte
}

func (r *fakeDecisionRing) AvailableBytes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.samples) * fileDecisionSize
}
func (r *fakeDecisionRing) SetDeadline(time.Time) {}
func (r *fakeDecisionRing) ReadInto(rec *ringbuf.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.samples) == 0 {
		return os.ErrDeadlineExceeded
	}
	rec.RawSample = r.samples[0]
	r.samples = r.samples[1:]
	return nil
}

func TestConsumeFileDecisionsDeliversAndReportsMalformed(t *testing.T) {
	ring := &fakeDecisionRing{samples: [][]byte{
		encodeDecision(FileDecision{PID: 1, Hook: FileHookOpen, Denied: true}),
		{1, 2, 3}, // malformed: reported, skipped
		encodeDecision(FileDecision{PID: 2, Hook: FileHookExec}),
	}}
	var mu sync.Mutex
	var got []FileDecision
	var errs int
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		ConsumeFileDecisionsEvery(ctx, ring, 5*time.Millisecond,
			func(d FileDecision) { mu.Lock(); got = append(got, d); mu.Unlock() },
			func(error) { mu.Lock(); errs++; mu.Unlock() })
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0].PID != 1 || !got[0].Denied || got[1].PID != 2 || errs != 1 {
		t.Fatalf("got %+v errs=%d", got, errs)
	}
}

func TestFileStatsSumsPerCPUValues(t *testing.T) {
	s := sumFileStats([][]uint64{
		{1, 2, 3, 4, 5}, // cpu 0
		{10, 20, 30, 40, 50},
	})
	want := FileStats{Decisions: 11, Emitted: 22, Suppressed: 33, RingFull: 44, Allowed: 55}
	if s != want {
		t.Fatalf("got %+v want %+v", s, want)
	}
}
