package netbpf

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// The kernel hashes these keys' raw bytes, so their layout must equal
// struct inode_key / struct allow_key in fmodret.bpf.c byte for byte.
func TestFileKeyLayoutMatchesKernel(t *testing.T) {
	if got := unsafe.Sizeof(fileInodeKey{}); got != 24 {
		t.Fatalf("fileInodeKey is %d bytes, kernel inode_key is 24", got)
	}
	if got := unsafe.Sizeof(fileAllowKey{}); got != 32 {
		t.Fatalf("fileAllowKey is %d bytes, kernel allow_key is 32", got)
	}
	k := fileInodeKey{Cgroup: 0x0102030405060708, Dev: 0x0a0b0c0d, Ino: 0x1112131415161718}
	b := make([]byte, 24)
	binary.NativeEndian.PutUint64(b[0:], k.Cgroup)
	binary.NativeEndian.PutUint32(b[8:], k.Dev)
	binary.NativeEndian.PutUint64(b[16:], k.Ino)
	if *(*[24]byte)(unsafe.Pointer(&k)) != [24]byte(b) {
		t.Fatalf("inode key bytes differ from the kernel layout:\n got %x\nwant %x", *(*[24]byte)(unsafe.Pointer(&k)), b)
	}
}

func TestFileLevelsRefcount(t *testing.T) {
	var l fileLevels
	if m := l.mask(); m != 0 {
		t.Fatalf("empty mask = %b", m)
	}
	if err := l.add(3); err != nil {
		t.Fatal(err)
	}
	if err := l.add(3); err != nil { // a second box at the same depth
		t.Fatal(err)
	}
	if err := l.add(5); err != nil {
		t.Fatal(err)
	}
	if m := l.mask(); m != 1<<3|1<<5 {
		t.Fatalf("mask = %b", m)
	}
	l.remove(3) // one box left at depth 3: the bit must stay
	if m := l.mask(); m != 1<<3|1<<5 {
		t.Fatalf("after one remove mask = %b, depth 3 still has a box", m)
	}
	l.remove(3)
	if m := l.mask(); m != 1<<5 {
		t.Fatalf("after both removes mask = %b", m)
	}
	l.remove(3) // removing what is not there must not underflow
	if m := l.mask(); m != 1<<5 {
		t.Fatalf("over-remove changed the mask: %b", m)
	}
}

// A box deeper than the kernel examines can never match: refuse it up front
// instead of silently watching nothing.
func TestFileLevelsRejectsTooDeep(t *testing.T) {
	var l fileLevels
	if err := l.add(fileMaxLevels); err == nil {
		t.Fatalf("level %d accepted; the kernel examines 0..%d", fileMaxLevels, fileMaxLevels-1)
	}
	if err := l.add(fileMaxLevels - 1); err != nil {
		t.Fatal(err)
	}
}
