//go:build ebpf_load && linux

// Real-kernel coverage for the exec allow list (#4009): the security_mmap_file
// program and the write refusal behave as the design assumed.
package netbpf

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// libsOf returns the shared objects ldd reports for a binary, loader included,
// and the loader's own path.
func libsOf(t *testing.T, bin string) (libs []string, loader string) {
	t.Helper()
	out, err := runIn(nil, "ldd", bin)
	if err != nil {
		t.Fatalf("ldd %s: %v %q", bin, err, out)
	}
	for _, line := range strings.Split(out, "\n") {
		for _, f := range strings.Fields(line) {
			if strings.HasPrefix(f, "/") {
				libs = append(libs, f)
				if strings.Contains(f, "ld-linux") {
					loader = f
				}
				break
			}
		}
	}
	if loader == "" {
		t.Fatalf("no loader in ldd %s: %q", bin, out)
	}
	return libs, loader
}

// admitting lists each binary and its libraries.
func admitting(t *testing.T, mode uint32, bins ...string) FilePolicyState {
	t.Helper()
	st := FilePolicyState{Mode: mode, ExecAllowList: true}
	for _, bin := range bins {
		libs, _ := libsOf(t, bin)
		for _, p := range append(libs, bin) {
			dev, ino := fpFileKey(t, p)
			mnt, _ := runIn(nil, "findmnt", "-n", "-o", "TARGET,FSTYPE,MAJ:MIN", "-T", p)
			t.Logf("admit %s dev=%d:%d ino=%d mount=%s", p, dev>>20, dev&0xfffff, ino, strings.TrimSpace(mnt))
			st.Admit = append(st.Admit, FileAdmitEntry{Dev: dev, Ino: ino})
		}
	}
	return st
}

func copyOf(t *testing.T, src string) string {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "copy-of-"+filepath.Base(src))
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFilePolicy_AllowListRefusesACopyOfAListedBinary(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpalexec")
	tool, copied := "/usr/bin/true", copyOf(t, "/usr/bin/true")
	wantAllowed(t, cg, copied) // negative control: nothing armed

	if err := fp.Apply(cg.id, fpTestLevel, admitting(t, fpModeDeny, tool)); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, tool)
	wantRefused(t, cg, copied)
	wantAllowed(t, nil, copied) // outside the box: untouched

	if err := fp.Remove(cg.id); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, copied)
}

// "ld.so ./copy" executes only the admitted loader, which then maps the copy.
func TestFilePolicy_AllowListRefusesLoadingACopyThroughTheLoader(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpalmmap")
	tool, copied := "/usr/bin/true", copyOf(t, "/usr/bin/true")
	_, loader := libsOf(t, tool)
	if err := fp.Apply(cg.id, fpTestLevel, admitting(t, fpModeDeny, tool)); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, loader, tool) // the loader works for an admitted file
	if out, err := runIn(cg, loader, copied); err == nil {
		t.Fatalf("the loader ran a copy that is not admitted: %q", out)
	}
	wantAllowed(t, nil, loader, copied)
}

func TestFilePolicy_AllowListRefusesWritingAnAdmittedFile(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpalwrite")
	listed := copyOf(t, "/usr/bin/true")
	other := secretFile(t)
	st := admitting(t, fpModeDeny, "/usr/bin/dd", "/usr/bin/cat")
	dev, ino := fpFileKey(t, listed)
	st.Admit = append(st.Admit, FileAdmitEntry{Dev: dev, Ino: ino})
	if err := fp.Apply(cg.id, fpTestLevel, st); err != nil {
		t.Fatal(err)
	}
	overwrite := func(p string) []string {
		return []string{"/usr/bin/dd", "if=/dev/zero", "of=" + p, "bs=1", "count=1", "conv=notrunc"}
	}
	wantAllowed(t, cg, overwrite(other)...) // positive control: dd can write
	// Judged by the file, not only the message: newer coreutils report EPERM as
	// "Permission denied". Root has no other reason to be refused here.
	before, err := os.ReadFile(listed)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runIn(cg, overwrite(listed)...); err == nil {
		t.Fatalf("an admitted file was opened for writing: %q", out)
	}
	if after, err := os.ReadFile(listed); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the admitted file changed: %v", err)
	}
	wantAllowed(t, cg, "/usr/bin/cat", listed) // reading it is fine
}

func TestFilePolicy_AllowListInLogModeRefusesNothing(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpallog")
	copied := copyOf(t, "/usr/bin/true")
	if err := fp.Apply(cg.id, fpTestLevel, admitting(t, fpModeLog, "/usr/bin/true")); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, copied)
}
