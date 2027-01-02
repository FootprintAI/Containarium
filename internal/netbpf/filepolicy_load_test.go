//go:build ebpf_load && linux

// Real-kernel coverage for the fmod_ret file-policy binding (#4013), in the
// ebpf-load lane (root, a BTF kernel, never a container): the compiled object
// loads and attaches both hooks, Apply makes an open or exec from a process in
// the box fail with EPERM, Remove restores it, an allowed executable is excepted
// by inode, a full map leaves the box untouched, and with the holder killed
// nothing is refused any more. Every test is named TestFilePolicy_* and the lane
// asserts the exact number that passed (filePolicyLoadTests in ebpf-load.yml).
package netbpf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ebpfLoadFilePolicyObjPath = "fmodret.bpf.o"
	fpModeLog                 = 1
	fpModeDeny                = 2
	fpOpOpen                  = 1
	fpOpExec                  = 2
	// the test cgroup is a direct child of the cgroup root
	fpTestLevel = 1
)

func loadFilePolicy(t *testing.T) *FilePolicy {
	t.Helper()
	obj, err := os.ReadFile(ebpfLoadFilePolicyObjPath)
	if err != nil {
		t.Fatalf("read %s: %v (built by `make build-bpf`)", ebpfLoadFilePolicyObjPath, err)
	}
	var fp *FilePolicy
	// The whole suite runs once per hook path on a kernel where both attach
	// (#4008): CONTAINARIUM_TEST_FILE_HOOK forces one; unset uses the default.
	switch forced := os.Getenv("CONTAINARIUM_TEST_FILE_HOOK"); forced {
	case "":
		fp, err = LoadFilePolicyFromBytes(obj)
	case FileHookPathFmodRet.String():
		fp, err = LoadFilePolicyVia(obj, FileHookPathFmodRet)
	case FileHookPathBPFLSM.String():
		fp, err = LoadFilePolicyVia(obj, FileHookPathBPFLSM)
	default:
		t.Fatalf("CONTAINARIUM_TEST_FILE_HOOK=%q: want fmod_ret or bpf-lsm", forced)
	}
	if err != nil {
		t.Fatalf("load the file policy: %v", err)
	}
	t.Cleanup(func() { _ = fp.Close() })
	return fp
}

func fpFileKey(t *testing.T, path string) (dev uint32, ino uint64) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return unix.Major(uint64(st.Dev))<<20 | unix.Minor(uint64(st.Dev)), st.Ino // #nosec G115 -- st.Dev is a device number
}

// runIn runs argv (in cg when non-nil) and returns its combined output and error.
func runIn(cg *testCgroup, argv ...string) (string, error) {
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- fixed test argv
	if cg != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cg.fd}
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func wantRefused(t *testing.T, cg *testCgroup, argv ...string) {
	t.Helper()
	out, err := runIn(cg, argv...)
	// cat reports "Operation not permitted"; a refused exec comes back from
	// fork/exec as "operation not permitted".
	if err == nil || !strings.Contains(strings.ToLower(out+err.Error()), "operation not permitted") {
		t.Fatalf("%v was not refused with EPERM: err=%v out=%q", argv, err, out)
	}
}

func wantAllowed(t *testing.T, cg *testCgroup, argv ...string) {
	t.Helper()
	if out, err := runIn(cg, argv...); err != nil {
		t.Fatalf("%v was refused: %v %q", argv, err, out)
	}
}

func secretFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte("hunter2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFilePolicy_LoadsAndAttachesBothHooks(t *testing.T) {
	fp := loadFilePolicy(t)
	if len(fp.links) != 4 {
		t.Fatalf("attached %d hooks, want 4 (security_file_open, security_bprm_check, security_mmap_file, security_file_mprotect)", len(fp.links))
	}
}

func TestFilePolicy_DefaultsToThePathTheLSMListSelects(t *testing.T) {
	obj, err := os.ReadFile(ebpfLoadFilePolicyObjPath)
	if err != nil {
		t.Fatalf("read %s: %v", ebpfLoadFilePolicyObjPath, err)
	}
	fp, err := LoadFilePolicyFromBytes(obj)
	if err != nil {
		t.Fatalf("LoadFilePolicyFromBytes: %v", err)
	}
	defer func() { _ = fp.Close() }()
	lsms, _ := os.ReadFile(activeLSMPath)
	t.Logf("active LSMs: %s; attached through %s", strings.TrimSpace(string(lsms)), fp.HookPath())
	if want := ActiveFileHookPath(); fp.HookPath() != want {
		t.Fatalf("attached through %s, the LSM list selects %s", fp.HookPath(), want)
	}
}

func TestFilePolicy_ApplyRefusesOpenAndRemoveRestoresIt(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpopen")
	secret := secretFile(t)
	dev, ino := fpFileKey(t, secret)

	// Negative control: nothing is registered, so nothing is refused.
	wantAllowed(t, cg, "cat", secret)

	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: dev, Ino: ino, Ops: fpOpOpen}}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	wantRefused(t, cg, "cat", secret)
	// The same open from outside the box is untouched.
	wantAllowed(t, nil, "cat", secret)

	if err := fp.Remove(cg.id); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	wantAllowed(t, cg, "cat", secret)
}

func TestFilePolicy_LogModeRecordsButRefusesNothing(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fplog")
	secret := secretFile(t)
	dev, ino := fpFileKey(t, secret)
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeLog, Deny: []FileDenyEntry{{Dev: dev, Ino: ino, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, "cat", secret)
}

// The op mask: a file listed for exec only stays readable, and the reverse.
func TestFilePolicy_OpMaskSeparatesOpenFromExec(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpops")
	tool := filepath.Join(t.TempDir(), "mytrue")
	src, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool, src, 0o755); err != nil {
		t.Fatal(err)
	}
	dev, ino := fpFileKey(t, tool)

	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: dev, Ino: ino, Ops: fpOpExec}}}); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, cg, tool)        // exec refused
	wantAllowed(t, cg, "cat", tool) // but it can still be read

	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: dev, Ino: ino, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	// A file listed for OPEN cannot be executed either: exec opens it through
	// the open hook. So both are refused here.
	wantRefused(t, cg, "cat", tool)
	wantRefused(t, cg, tool)
}

// An allowed executable is excepted by its own inode; another program is not.
func TestFilePolicy_AllowedExecutableIsExceptedByInode(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpallow")
	secret := secretFile(t)
	dir := t.TempDir()
	friend := filepath.Join(dir, "friendcat")
	src, err := os.ReadFile("/bin/cat")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(friend, src, 0o755); err != nil {
		t.Fatal(err)
	}
	dev, ino := fpFileKey(t, secret)
	exeDev, exeIno := fpFileKey(t, friend)
	st := FilePolicyState{
		Mode:  fpModeDeny,
		Deny:  []FileDenyEntry{{Dev: dev, Ino: ino, Ops: fpOpOpen}},
		Allow: []FileAllowEntry{{Dev: dev, Ino: ino, ExeDev: exeDev, ExeIno: exeIno}},
	}
	if err := fp.Apply(cg.id, fpTestLevel, st); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, friend, secret)
	wantRefused(t, cg, "cat", secret) // same program name, different inode
}

// Apply replaces: a file dropped from the policy is readable again.
func TestFilePolicy_ApplyReplacesTheBoxState(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpreplace")
	a, b := secretFile(t), secretFile(t)
	da, ia := fpFileKey(t, a)
	db, ib := fpFileKey(t, b)
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: da, Ino: ia, Ops: fpOpOpen}, {Dev: db, Ino: ib, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, cg, "cat", a)
	wantRefused(t, cg, "cat", b)
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: db, Ino: ib, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, "cat", a)
	wantRefused(t, cg, "cat", b)
}

// Closing the holder detaches the hooks (the links are not pinned).
func TestFilePolicy_CloseDetachesTheHooks(t *testing.T) {
	obj, err := os.ReadFile(ebpfLoadFilePolicyObjPath)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := LoadFilePolicyFromBytes(obj)
	if err != nil {
		t.Fatal(err)
	}
	cg := newTestCgroup(t, "fpclose")
	secret := secretFile(t)
	dev, ino := fpFileKey(t, secret)
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: dev, Ino: ino, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, cg, "cat", secret)
	if err := fp.Close(); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, "cat", secret)
}

// A full shared map reports ErrFileMapFull and leaves the box as it was.
func TestFilePolicy_FullMapIsReportedAndLeavesTheBoxUntouched(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpfull")
	secret := secretFile(t)
	dev, ino := fpFileKey(t, secret)
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: dev, Ino: ino, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	// deny_inodes holds 4096 entries; one more box with more than that cannot fit.
	big := FilePolicyState{Mode: fpModeDeny}
	for i := 0; i < 4200; i++ {
		big.Deny = append(big.Deny, FileDenyEntry{Dev: 1, Ino: uint64(1_000_000 + i), Ops: fpOpOpen})
	}
	err := fp.Apply(cg.id+1_000_000, fpTestLevel, big)
	if !errors.Is(err, ErrFileMapFull) {
		t.Fatalf("Apply of an oversize state = %v, want ErrFileMapFull", err)
	}
	wantRefused(t, cg, "cat", secret) // the first box still holds
	if len(fp.bind.boxes) != 1 {
		t.Fatalf("the failed box was kept: %d boxes", len(fp.bind.boxes))
	}
}

// With the holder killed, nothing is refused afterwards: the kernel drops the
// links with the process, so a crashed daemon never leaves a box locked out.
func TestFilePolicy_KilledHolderRefusesNothingAfterwards(t *testing.T) {
	if os.Getenv("FILEPOLICY_HOLDER") == "1" {
		return // this process is the child; see TestFilePolicy_HolderChild
	}
	cg := newTestCgroup(t, "fpkill")
	secret := secretFile(t)
	dev, ino := fpFileKey(t, secret)

	cmd := exec.Command(os.Args[0], "-test.run=^TestFilePolicy_HolderChild$", "-test.v") // #nosec G204 -- re-executes this test binary
	cmd.Env = append(os.Environ(), "FILEPOLICY_HOLDER=1",
		"FP_CG="+strconv.FormatUint(cg.id, 10), "FP_DEV="+strconv.FormatUint(uint64(dev), 10), "FP_INO="+strconv.FormatUint(ino, 10))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "HOLDER_READY") {
				ready <- true
				io.Copy(io.Discard, stdout) //nolint:errcheck
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("the holder exited before it was ready")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the holder never became ready")
	}
	wantRefused(t, cg, "cat", secret)

	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := runIn(cg, "cat", secret); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the open is still refused 10s after the holder was killed")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestFilePolicy_HolderChild is the child of the kill test: it loads, applies a
// deny from its environment and waits to be killed. Run on its own it does
// nothing, so it passes in the normal sweep.
func TestFilePolicy_HolderChild(t *testing.T) {
	if os.Getenv("FILEPOLICY_HOLDER") != "1" {
		return
	}
	cgID, _ := strconv.ParseUint(os.Getenv("FP_CG"), 10, 64)
	dev, _ := strconv.ParseUint(os.Getenv("FP_DEV"), 10, 32)
	ino, _ := strconv.ParseUint(os.Getenv("FP_INO"), 10, 64)
	fp := loadFilePolicy(t)
	if err := fp.Apply(cgID, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: uint32(dev), Ino: ino, Ops: fpOpOpen}}}); err != nil { // #nosec G115 -- parsed with bitSize 32
		t.Fatal(err)
	}
	fmt.Println("HOLDER_READY")
	time.Sleep(10 * time.Minute)
}

// A refused open produces one decision record with the caller, the file and the
// box, and moves the kernel counters (#4014).
func TestFilePolicy_DeniedOpenEmitsADecisionAndMovesTheCounters(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpdecision")
	secret := secretFile(t)
	dev, ino := fpFileKey(t, secret)
	rd, err := fp.NewDecisionReader()
	if err != nil {
		t.Fatalf("NewDecisionReader: %v", err)
	}
	t.Cleanup(func() { _ = rd.Close() })
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: dev, Ino: ino, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, cg, "cat", secret)

	// The program submits without waking the reader: poll with a deadline.
	var got *FileDecision
	deadline := time.Now().Add(5 * time.Second)
	for got == nil && time.Now().Before(deadline) {
		rd.SetDeadline(time.Now().Add(100 * time.Millisecond))
		rec, err := rd.Read()
		if err != nil {
			continue
		}
		d, perr := ParseFileDecision(rec.RawSample)
		if perr != nil {
			t.Fatal(perr)
		}
		if d.CgroupID == cg.id {
			got = &d
		}
	}
	if got == nil {
		t.Fatal("no decision record for the refused open")
	}
	if !got.Denied || got.Hook != FileHookOpen || got.Ino != ino || got.Dev != dev || got.Comm != "cat" || got.PID == 0 {
		t.Fatalf("decision = %+v, want a denied open of ino %d by cat", *got, ino)
	}
	st, err := fp.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if st.Decisions < 1 || st.Emitted < 1 {
		t.Fatalf("counters did not move: %+v", st)
	}
}
