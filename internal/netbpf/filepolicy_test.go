package netbpf

import (
	"errors"
	"reflect"
	"sort"
	"testing"
)

// fakeFileMaps records what the kernel maps would hold.
type fakeFileMaps struct {
	watched map[uint64]uint32
	deny    map[fileInodeKey]uint32
	allow   map[fileAllowKey]uint32
	levels  uint64
	cap     int // max entries per hash map; 0 = unlimited
}

func newFakeFileMaps() *fakeFileMaps {
	return &fakeFileMaps{watched: map[uint64]uint32{}, deny: map[fileInodeKey]uint32{}, allow: map[fileAllowKey]uint32{}}
}
func (f *fakeFileMaps) full(n int) bool                     { return f.cap > 0 && n >= f.cap }
func (f *fakeFileMaps) putWatched(c uint64, m uint32) error { f.watched[c] = m; return nil }
func (f *fakeFileMaps) delWatched(c uint64) error           { delete(f.watched, c); return nil }
func (f *fakeFileMaps) putDeny(k fileInodeKey, ops uint32) error {
	if _, ok := f.deny[k]; !ok && f.full(len(f.deny)) {
		return errFileMapFull
	}
	f.deny[k] = ops
	return nil
}
func (f *fakeFileMaps) delDeny(k fileInodeKey) error { delete(f.deny, k); return nil }
func (f *fakeFileMaps) putAllow(k fileAllowKey) error {
	if _, ok := f.allow[k]; !ok && f.full(len(f.allow)) {
		return errFileMapFull
	}
	f.allow[k] = 1
	return nil
}
func (f *fakeFileMaps) delAllow(k fileAllowKey) error { delete(f.allow, k); return nil }
func (f *fakeFileMaps) putLevels(m uint64) error      { f.levels = m; return nil }

func denyKeys(m *fakeFileMaps) []uint64 {
	var out []uint64
	for k := range m.deny {
		out = append(out, k.Ino)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func TestApplyWritesKeysModeAndLevel(t *testing.T) {
	m := newFakeFileMaps()
	b := newFileBinding(m)
	err := b.apply(100, 3, FilePolicyState{
		Mode:  2,
		Deny:  []FileDenyEntry{{Dev: 7, Ino: 11, Ops: 1}, {Dev: 7, Ino: 12, Ops: 2}},
		Allow: []FileAllowEntry{{Dev: 7, Ino: 11, ExeDev: 8, ExeIno: 21}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.watched[100] != 2 || m.levels != 1<<3 || len(m.deny) != 2 || len(m.allow) != 1 {
		t.Fatalf("state = watched %v levels %b deny %v allow %v", m.watched, m.levels, m.deny, m.allow)
	}
	if m.deny[fileInodeKey{Cgroup: 100, Dev: 7, Ino: 12}] != 2 {
		t.Errorf("the op mask did not reach the kernel key: %v", m.deny)
	}
	if _, ok := m.allow[fileAllowKey{Cgroup: 100, Dev: 7, Ino: 11, ExeDev: 8, ExeIno: 21}]; !ok {
		t.Errorf("allow key missing: %v", m.allow)
	}
}

// Apply replaces: keys the new state no longer lists must leave the kernel.
func TestApplyReplacesAndDeletesStaleKeys(t *testing.T) {
	m := newFakeFileMaps()
	b := newFileBinding(m)
	_ = b.apply(100, 3, FilePolicyState{Mode: 2, Deny: []FileDenyEntry{{Dev: 7, Ino: 11, Ops: 1}, {Dev: 7, Ino: 12, Ops: 1}},
		Allow: []FileAllowEntry{{Dev: 7, Ino: 11, ExeDev: 8, ExeIno: 21}}})
	if err := b.apply(100, 3, FilePolicyState{Mode: 1, Deny: []FileDenyEntry{{Dev: 7, Ino: 12, Ops: 3}}}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(denyKeys(m), []uint64{12}) || len(m.allow) != 0 {
		t.Fatalf("stale keys left behind: deny %v allow %v", m.deny, m.allow)
	}
	if m.watched[100] != 1 || m.deny[fileInodeKey{Cgroup: 100, Dev: 7, Ino: 12}] != 3 {
		t.Fatalf("mode/ops not replaced: %v %v", m.watched, m.deny)
	}
}

func TestApplyDoesNotTouchOtherCgroups(t *testing.T) {
	m := newFakeFileMaps()
	b := newFileBinding(m)
	_ = b.apply(100, 3, FilePolicyState{Mode: 2, Deny: []FileDenyEntry{{Dev: 7, Ino: 11, Ops: 1}}})
	_ = b.apply(200, 3, FilePolicyState{Mode: 2, Deny: []FileDenyEntry{{Dev: 7, Ino: 11, Ops: 1}}})
	if err := b.remove(100); err != nil {
		t.Fatal(err)
	}
	if len(m.deny) != 1 || m.watched[200] != 2 || m.levels != 1<<3 {
		t.Fatalf("removing box 100 disturbed box 200: %v %v %b", m.deny, m.watched, m.levels)
	}
	if err := b.remove(200); err != nil {
		t.Fatal(err)
	}
	if len(m.deny) != 0 || len(m.watched) != 0 || m.levels != 0 {
		t.Fatalf("not clean after the last remove: %v %v %b", m.deny, m.watched, m.levels)
	}
}

func TestRemoveUnknownCgroupIsNotAnError(t *testing.T) {
	if err := newFileBinding(newFakeFileMaps()).remove(999); err != nil {
		t.Fatal(err)
	}
}

// A full shared map reports ErrFileMapFull and leaves the box as it was.
func TestApplyFullMapRollsBack(t *testing.T) {
	m := newFakeFileMaps()
	m.cap = 2
	b := newFileBinding(m)
	_ = b.apply(100, 3, FilePolicyState{Mode: 2, Deny: []FileDenyEntry{{Dev: 7, Ino: 1, Ops: 1}}})
	err := b.apply(200, 4, FilePolicyState{Mode: 2, Deny: []FileDenyEntry{{Dev: 7, Ino: 2, Ops: 1}, {Dev: 7, Ino: 3, Ops: 1}}})
	if !errors.Is(err, ErrFileMapFull) {
		t.Fatalf("err = %v, want ErrFileMapFull", err)
	}
	if len(m.deny) != 1 || m.watched[200] != 0 || m.levels != 1<<3 {
		t.Fatalf("partial write left behind: deny %v watched %v levels %b", m.deny, m.watched, m.levels)
	}
	// The failed box holds nothing, so a later remove is a no-op, not a leak.
	if err := b.remove(200); err != nil {
		t.Fatal(err)
	}
}

func TestApplyTooDeepRefusedBeforeAnyWrite(t *testing.T) {
	m := newFakeFileMaps()
	err := newFileBinding(m).apply(100, fileMaxLevels, FilePolicyState{Mode: 2, Deny: []FileDenyEntry{{Dev: 7, Ino: 1, Ops: 1}}})
	if err == nil || len(m.deny) != 0 || len(m.watched) != 0 {
		t.Fatalf("err=%v deny=%v watched=%v", err, m.deny, m.watched)
	}
}

// When a box moves to another depth (re-created cgroup), its old level bit
// must not linger.
func TestApplyLevelChangeMovesTheBit(t *testing.T) {
	m := newFakeFileMaps()
	b := newFileBinding(m)
	_ = b.apply(100, 3, FilePolicyState{Mode: 2})
	_ = b.apply(100, 5, FilePolicyState{Mode: 2})
	if m.levels != 1<<5 {
		t.Fatalf("levels = %b, want only depth 5", m.levels)
	}
}
