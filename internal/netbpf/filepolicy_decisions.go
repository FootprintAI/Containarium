package netbpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

// The decision stream of the fmod_ret object (#4014, design #4002): one record
// per (cgroup, inode, hook) per 100 ms, submitted without waking the reader. The
// verdict itself is never rate limited; only this record is.

const (
	fileDecisionSize = 48 // struct decision in fmodret.bpf.c
	fileCommLen      = 16

	// FileHookOpen and FileHookExec are the kernel's HOOK_* values.
	FileHookOpen uint32 = 1
	FileHookExec uint32 = 2
	// FileHookWrite and FileHookMmap are only raised in an exec allow-list box.
	FileHookWrite uint32 = 3
	FileHookMmap  uint32 = 4

	mapFileDecisions = "decisions"
	mapFileStats     = "stats"

	// FileDrainInterval is how often the decision ring is drained.
	FileDrainInterval = 50 * time.Millisecond
	fileBurstRecords  = 256
)

// FileDecision is one decoded `struct decision`.
type FileDecision struct {
	PID      uint32 // host pid namespace
	Hook     uint32 // FileHookOpen or FileHookExec
	Denied   bool   // true: -EPERM returned; false: recorded only
	Dev      uint32
	Ino      uint64
	CgroupID uint64
	Comm     string
}

// ParseFileDecision decodes one ring sample.
func ParseFileDecision(raw []byte) (FileDecision, error) {
	if len(raw) < fileDecisionSize {
		return FileDecision{}, fmt.Errorf("netbpf: file decision: short sample (%d bytes, want %d)", len(raw), fileDecisionSize)
	}
	d := FileDecision{
		PID:      binary.NativeEndian.Uint32(raw[0:]),
		Hook:     binary.NativeEndian.Uint32(raw[4:]),
		Denied:   binary.NativeEndian.Uint32(raw[8:]) != 0,
		Dev:      binary.NativeEndian.Uint32(raw[12:]),
		Ino:      binary.NativeEndian.Uint64(raw[16:]),
		CgroupID: binary.NativeEndian.Uint64(raw[24:]),
	}
	comm := raw[32 : 32+fileCommLen]
	n := 0
	for n < len(comm) && comm[n] != 0 {
		n++
	}
	d.Comm = string(comm[:n])
	return d, nil
}

// ConsumeFileDecisionsEvery drains the decision ring in timed batches until ctx
// ends or the reader is closed (interval <= 0 means FileDrainInterval). A
// malformed sample is reported via onError and skipped; a reader error other
// than ErrClosed is reported and ends the loop. Close the reader only AFTER this
// returns.
func ConsumeFileDecisionsEvery(ctx context.Context, rd ringRecordReader, interval time.Duration, sink func(FileDecision), onError func(error)) {
	if interval <= 0 {
		interval = FileDrainInterval
	}
	report := func(err error) {
		if onError != nil {
			onError(err)
		}
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var rec ringbuf.Record
	burst := false
	for {
		if burst {
			if ctx.Err() != nil {
				return
			}
		} else {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
		n := 0
		if rd.AvailableBytes() > 0 {
			rd.SetDeadline(time.Now())
			for {
				if ctx.Err() != nil {
					return
				}
				err := rd.ReadInto(&rec)
				if err == nil {
					d, perr := ParseFileDecision(rec.RawSample)
					if perr != nil {
						report(perr)
						continue
					}
					n++
					sink(d)
					continue
				}
				if errors.Is(err, os.ErrDeadlineExceeded) {
					break
				}
				if !errors.Is(err, ringbuf.ErrClosed) {
					report(fmt.Errorf("netbpf: file policy: ring read: %w", err))
				}
				return
			}
		}
		burst = n >= fileBurstRecords
	}
}

// FileStats are the kernel's cumulative counters, summed over CPUs.
type FileStats struct {
	Decisions  uint64 // verdicts reached (denied or logged)
	Emitted    uint64 // ring records written
	Suppressed uint64 // ring records skipped by the 100 ms per-key limit
	RingFull   uint64 // ring records dropped because the ring was full
	Allowed    uint64 // matches excepted by the allow list
}

func sumFileStats(perCPU [][]uint64) FileStats {
	var s FileStats
	for _, v := range perCPU {
		if len(v) < 5 {
			continue
		}
		s.Decisions += v[0]
		s.Emitted += v[1]
		s.Suppressed += v[2]
		s.RingFull += v[3]
		s.Allowed += v[4]
	}
	return s
}

// NewDecisionReader opens a reader on the decision ring. Close it after the
// consumer has returned.
func (f *FilePolicy) NewDecisionReader() (*ringbuf.Reader, error) {
	return ringbuf.NewReader(f.coll.Maps[mapFileDecisions])
}

// Stats reads the kernel counters.
func (f *FilePolicy) Stats() (FileStats, error) {
	var out FileStats
	var perCPU [][]uint64
	vals := make([]uint64, 0)
	m := f.coll.Maps[mapFileStats]
	for i := uint32(0); i < 5; i++ {
		if err := m.Lookup(&i, &vals); err != nil {
			return out, fmt.Errorf("netbpf: file policy: read stats[%d]: %w", i, err)
		}
		if perCPU == nil {
			perCPU = make([][]uint64, len(vals))
			for c := range perCPU {
				perCPU[c] = make([]uint64, 5)
			}
		}
		for c, v := range vals {
			perCPU[c][i] = v
		}
	}
	return sumFileStats(perCPU), nil
}
