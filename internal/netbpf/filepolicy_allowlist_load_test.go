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

// sandbox holds copies of the loader, each binary and their libraries in one
// directory on the temp filesystem. Everything runs through the copied loader,
// so no admitted file sits on the host's root filesystem: in the CI VM that is
// an overlay across filesystems, where stat reports a device the kernel does
// not use and no key would match.
type sandbox struct{ dir, loader string }

func newSandbox(t *testing.T, bins ...string) sandbox {
	t.Helper()
	box := sandbox{dir: t.TempDir()}
	for _, bin := range bins {
		libs, loader := libsOf(t, bin)
		box.loader = filepath.Join(box.dir, filepath.Base(loader))
		for _, p := range append(libs, bin) {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(box.path(p), b, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	return box
}

func (s sandbox) path(p string) string { return filepath.Join(s.dir, filepath.Base(p)) }

// run is the argv that executes a sandboxed binary through the sandboxed loader.
func (s sandbox) run(bin string, args ...string) []string {
	return append([]string{s.loader, "--library-path", s.dir, s.path(bin)}, args...)
}

// admitting lists every file now in the sandbox.
func (s sandbox) admitting(t *testing.T, mode uint32) FilePolicyState {
	t.Helper()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	st := FilePolicyState{Mode: mode, ExecAllowList: true}
	for _, e := range entries {
		dev, ino := fpFileKey(t, filepath.Join(s.dir, e.Name()))
		st.Admit = append(st.Admit, FileAdmitEntry{Dev: dev, Ino: ino})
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

// The loader is itself an executable that needs nothing else, so it stands in
// for "a listed binary" run directly.
func TestFilePolicy_AllowListRefusesACopyOfAListedBinary(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpalexec")
	box := newSandbox(t, "/usr/bin/true")
	copied := copyOf(t, box.loader)
	wantAllowed(t, cg, copied, "--version") // negative control: nothing armed

	if err := fp.Apply(cg.id, fpTestLevel, box.admitting(t, fpModeDeny)); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, box.loader, "--version")
	wantRefused(t, cg, copied, "--version")
	wantAllowed(t, nil, copied, "--version") // outside the box: untouched

	if err := fp.Remove(cg.id); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, copied, "--version")
}

// "ld.so ./copy" executes only the admitted loader, which then maps the copy.
func TestFilePolicy_AllowListRefusesLoadingACopyThroughTheLoader(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpalmmap")
	box := newSandbox(t, "/usr/bin/true")
	copied := copyOf(t, "/usr/bin/true")
	st := box.admitting(t, fpModeDeny)
	if err := fp.Apply(cg.id, fpTestLevel, st); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, box.run("/usr/bin/true")...) // an admitted file loads
	through := []string{box.loader, "--library-path", box.dir, copied}
	if out, err := runIn(cg, through...); err == nil {
		t.Fatalf("the loader ran a copy that is not admitted: %q", out)
	}
	wantAllowed(t, nil, through...)
}

func TestFilePolicy_AllowListRefusesWritingAnAdmittedFile(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpalwrite")
	box := newSandbox(t, "/usr/bin/true", "/usr/bin/dd", "/usr/bin/cat")
	other := secretFile(t)
	listed := box.path("/usr/bin/true")
	if err := fp.Apply(cg.id, fpTestLevel, box.admitting(t, fpModeDeny)); err != nil {
		t.Fatal(err)
	}
	overwrite := func(p string) []string {
		return box.run("/usr/bin/dd", "if=/dev/zero", "of="+p, "bs=1", "count=1", "conv=notrunc")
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
	wantAllowed(t, cg, box.run("/usr/bin/cat", listed)...) // reading it is fine
}

func TestFilePolicy_AllowListInLogModeRefusesNothing(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpallog")
	box := newSandbox(t, "/usr/bin/true")
	copied := copyOf(t, box.loader)
	if err := fp.Apply(cg.id, fpTestLevel, box.admitting(t, fpModeLog)); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, copied, "--version")
}
