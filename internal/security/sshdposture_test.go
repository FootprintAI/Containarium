package security

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lxc/incus/v7/shared/api"

	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	"github.com/footprintai/containarium/pkg/core/sshdpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeBox is one box's filesystem + incus config as the reconciler sees it
// through the Backend: files by absolute path, drop-in dir entries derived
// from them, and every write/exec/config-set recorded.
type fakeBox struct {
	files  map[string]string
	config map[string]string

	writes    map[string]string
	execs     []string
	setCfg    map[string]string
	writeErr  error
	setCfgErr error // SetConfig fails (the marker cannot be stamped)
}

func newFakeBox(files map[string]string, marked bool) *fakeBox {
	b := &fakeBox{files: map[string]string{}, config: map[string]string{}, writes: map[string]string{}, setCfg: map[string]string{}}
	for k, v := range files {
		b.files[k] = v
	}
	if marked {
		b.config[sshdpolicy.MarkerKey] = sshdpolicy.MarkerValue
	}
	return b
}

func (b *fakeBox) backend() *incustest.MockBackend {
	m := incustest.NewMockBackend()
	m.ReadFileFunc = func(_, path string) ([]byte, error) {
		c, ok := b.files[path]
		if !ok {
			// What the Incus file API answers for a missing path.
			return nil, api.StatusErrorf(http.StatusNotFound, "not found")
		}
		return []byte(c), nil
	}
	m.ListDirFunc = func(_, path string) ([]string, error) {
		var out []string
		for p := range b.files {
			if strings.HasPrefix(p, path+"/") {
				out = append(out, strings.TrimPrefix(p, path+"/"))
			}
		}
		if len(out) == 0 {
			// What the Incus file API answers for a missing path.
			return nil, api.StatusErrorf(http.StatusNotFound, "not found")
		}
		return out, nil
	}
	m.WriteFileFunc = func(_, path string, content []byte, _ string) error {
		if b.writeErr != nil {
			return b.writeErr
		}
		b.writes[path] = string(content)
		b.files[path] = string(content)
		return nil
	}
	m.ExecFunc = func(_ string, cmd []string) error {
		b.execs = append(b.execs, strings.Join(cmd, " "))
		return nil
	}
	m.GetRawInstanceFunc = func(string) (map[string]string, string, error) { return b.config, "", nil }
	m.SetConfigFunc = func(_, k, v string) error {
		if b.setCfgErr != nil {
			return b.setCfgErr
		}
		b.setCfg[k] = v
		b.config[k] = v
		return nil
	}
	return m
}

type fakeSink struct{ findings []*threatdetect.Finding }

func (s *fakeSink) Upsert(_ context.Context, f *threatdetect.Finding) (*threatdetect.Finding, error) {
	s.findings = append(s.findings, f)
	return f, nil
}

const imageDefaultMain = "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n"

var managed = string(sshdpolicy.DropInContent())

func TestReconcileBox_ImageDefaultIsBackfilledSilently(t *testing.T) {
	box := newFakeBox(map[string]string{sshdpolicy.MainConfigPath: imageDefaultMain}, false)
	sink := &fakeSink{}
	r := NewSSHDPostureReconciler(box.backend(), sink, 0)

	out, err := r.ReconcileBox(context.Background(), "alice-container")
	if err != nil {
		t.Fatal(err)
	}
	if !out.Backfilled || !out.Remediated || !out.Compliant || out.Finding != nil {
		t.Fatalf("want silent backfill, got %+v", out)
	}
	if box.writes[sshdpolicy.DropInPath] != managed {
		t.Errorf("managed drop-in not written: %q", box.writes)
	}
	if !containsPrefix(box.execs, "sh -c systemctl reload") {
		t.Errorf("sshd not reloaded after write: %v", box.execs)
	}
	if box.setCfg[sshdpolicy.MarkerKey] != sshdpolicy.MarkerValue {
		t.Errorf("marker not set: %v", box.setCfg)
	}
	if len(sink.findings) != 0 {
		t.Errorf("a never-managed box must not raise a finding on backfill: %+v", sink.findings)
	}
}

func TestReconcileBox_CompliantBoxIsUntouched(t *testing.T) {
	box := newFakeBox(map[string]string{
		sshdpolicy.MainConfigPath: imageDefaultMain,
		sshdpolicy.DropInPath:     managed,
	}, true)
	sink := &fakeSink{}
	out, err := NewSSHDPostureReconciler(box.backend(), sink, 0).ReconcileBox(context.Background(), "alice-container")
	if err != nil {
		t.Fatal(err)
	}
	if !out.Compliant || out.Remediated || out.Finding != nil {
		t.Fatalf("want untouched, got %+v", out)
	}
	if len(box.writes) != 0 || len(box.execs) != 0 || len(box.setCfg) != 0 {
		t.Errorf("compliant box must see no writes/execs/config: %v %v %v", box.writes, box.execs, box.setCfg)
	}
}

// A fresh create wrote the drop-in but no marker yet: the first pass only
// sets the marker.
func TestReconcileBox_FreshCreateGetsMarked(t *testing.T) {
	box := newFakeBox(map[string]string{
		sshdpolicy.MainConfigPath: imageDefaultMain,
		sshdpolicy.DropInPath:     managed,
	}, false)
	if _, err := NewSSHDPostureReconciler(box.backend(), nil, 0).ReconcileBox(context.Background(), "alice-container"); err != nil {
		t.Fatal(err)
	}
	if box.setCfg[sshdpolicy.MarkerKey] != sshdpolicy.MarkerValue || len(box.writes) != 0 {
		t.Errorf("want marker only, got writes=%v cfg=%v", box.writes, box.setCfg)
	}
}

func TestReconcileBox_DeletedDropInIsRewrittenAndRecorded(t *testing.T) {
	box := newFakeBox(map[string]string{sshdpolicy.MainConfigPath: imageDefaultMain}, true)
	sink := &fakeSink{}
	r := NewSSHDPostureReconciler(box.backend(), sink, 0)
	r.SetBackendID("backend-a")

	out, err := r.ReconcileBox(context.Background(), "alice-container")
	if err != nil {
		t.Fatal(err)
	}
	if !out.Remediated || !out.Compliant || out.Backfilled || out.Finding == nil {
		t.Fatalf("want remediate+finding, got %+v", out)
	}
	if box.writes[sshdpolicy.DropInPath] != managed {
		t.Errorf("drop-in not re-asserted")
	}
	if len(sink.findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(sink.findings))
	}
	f := sink.findings[0]
	if f.Rule != pb.ThreatRuleId_THREAT_RULE_ID_BOX_SSHD_PASSWORD_AUTH {
		t.Errorf("rule = %v", f.Rule)
	}
	if f.Severity != pb.ThreatSeverity_THREAT_SEVERITY_MEDIUM {
		t.Errorf("closed-in-pass tampering should be MEDIUM, got %v", f.Severity)
	}
	if f.TenantID != "alice" || f.Container != "alice-container" || f.Subject != "alice-container" || f.BackendID != "backend-a" {
		t.Errorf("attribution: %+v", f)
	}
	var sawPassword, sawDropIn bool
	for _, c := range f.Evidence.Configs {
		switch c.Directive {
		case "PasswordAuthentication":
			sawPassword = true
			if c.Value != "yes" || !c.Remediated || !strings.Contains(c.Path, "sshd default") {
				t.Errorf("password evidence: %+v", c)
			}
		case "ManagedDropIn":
			sawDropIn = true
			if !c.Remediated || c.Note != "managed drop-in missing" {
				t.Errorf("drop-in evidence: %+v", c)
			}
		}
	}
	if !sawPassword || !sawDropIn {
		t.Errorf("evidence incomplete: %+v", f.Evidence.Configs)
	}
}

// The tenant cannot be beaten lexically: a drop-in sorting before ours wins
// under first-match. The pass cannot close that, so it is HIGH and the
// evidence names the tenant's file.
func TestReconcileBox_EarlierDropInOverridesIsHighAndAttributed(t *testing.T) {
	box := newFakeBox(map[string]string{
		sshdpolicy.MainConfigPath:           imageDefaultMain,
		sshdpolicy.DropInPath:               managed,
		sshdpolicy.DropInDir + "/00-0.conf": "PasswordAuthentication yes\n",
	}, true)
	sink := &fakeSink{}
	out, err := NewSSHDPostureReconciler(box.backend(), sink, 0).ReconcileBox(context.Background(), "alice-container")
	if err != nil {
		t.Fatal(err)
	}
	if out.Compliant || out.Remediated || out.Finding == nil {
		t.Fatalf("want open HIGH finding without rewrite (drop-in intact), got %+v", out)
	}
	f := sink.findings[0]
	if f.Severity != pb.ThreatSeverity_THREAT_SEVERITY_HIGH {
		t.Errorf("still-permissive box must be HIGH, got %v", f.Severity)
	}
	if len(f.Evidence.Configs) != 1 || f.Evidence.Configs[0].Path != sshdpolicy.DropInDir+"/00-0.conf" || f.Evidence.Configs[0].Remediated {
		t.Errorf("evidence must point at the tenant's file, unremediated: %+v", f.Evidence.Configs)
	}
}

func TestReconcileBox_AlteredDropInNoteAndMainFileAttribution(t *testing.T) {
	box := newFakeBox(map[string]string{
		sshdpolicy.MainConfigPath: imageDefaultMain + "PasswordAuthentication yes\n",
		sshdpolicy.DropInPath:     "# edited\nPasswordAuthentication yes\n",
	}, true)
	sink := &fakeSink{}
	if _, err := NewSSHDPostureReconciler(box.backend(), sink, 0).ReconcileBox(context.Background(), "bob-container"); err != nil {
		t.Fatal(err)
	}
	f := sink.findings[0]
	for _, c := range f.Evidence.Configs {
		if c.Directive == "ManagedDropIn" && c.Note != "managed drop-in altered" {
			t.Errorf("note = %q", c.Note)
		}
		if c.Directive == "PasswordAuthentication" && c.Path != sshdpolicy.DropInPath {
			t.Errorf("the altered drop-in sets it first; path = %q", c.Path)
		}
	}
	if box.files[sshdpolicy.DropInPath] != managed {
		t.Error("altered drop-in not restored")
	}
}

func TestReconcileBox_NoSSHDIsSkipped(t *testing.T) {
	box := newFakeBox(map[string]string{}, false)
	sink := &fakeSink{}
	out, err := NewSSHDPostureReconciler(box.backend(), sink, 0).ReconcileBox(context.Background(), "minimal-container")
	if err != nil {
		t.Fatal(err)
	}
	if out.Skipped == "" || len(box.writes) != 0 || len(box.setCfg) != 0 || len(sink.findings) != 0 {
		t.Errorf("box without sshd must be skipped untouched: %+v writes=%v cfg=%v", out, box.writes, box.setCfg)
	}
}

func TestReconcileBox_NilSinkStillRemediates(t *testing.T) {
	box := newFakeBox(map[string]string{sshdpolicy.MainConfigPath: imageDefaultMain}, true)
	out, err := NewSSHDPostureReconciler(box.backend(), nil, 0).ReconcileBox(context.Background(), "alice-container")
	if err != nil {
		t.Fatal(err)
	}
	if !out.Remediated || out.Finding == nil || box.writes[sshdpolicy.DropInPath] != managed {
		t.Errorf("remediation must not depend on a sink: %+v", out)
	}
}

func TestReconcileBox_WriteFailureIsAnError(t *testing.T) {
	box := newFakeBox(map[string]string{sshdpolicy.MainConfigPath: imageDefaultMain}, true)
	box.writeErr = errors.New("push failed")
	if _, err := NewSSHDPostureReconciler(box.backend(), &fakeSink{}, 0).ReconcileBox(context.Background(), "alice-container"); err == nil {
		t.Fatal("a failed re-assert must surface as an error, not a silent pass")
	}
}

func TestReconcileAll_OnlyRunningUserBoxes(t *testing.T) {
	box := newFakeBox(map[string]string{sshdpolicy.MainConfigPath: imageDefaultMain}, false)
	m := box.backend()
	m.ListContainersFunc = func() ([]incus.ContainerInfo, error) {
		return []incus.ContainerInfo{
			{Name: "alice-container", State: "Running"},
			{Name: "bob-container", State: "Stopped"},
			{Name: "containarium-core-postgres", State: "Running", Role: incus.RolePostgres},
		}, nil
	}
	s := NewSSHDPostureReconciler(m, &fakeSink{}, 0).ReconcileAll(context.Background())
	if s.Boxes != 1 || s.Backfilled != 1 || s.Errors != 0 {
		t.Errorf("summary = %s", s)
	}
}

func TestNewSSHDPostureReconciler_DefaultInterval(t *testing.T) {
	if r := NewSSHDPostureReconciler(incustest.NewMockBackend(), nil, 0); r.interval != DefaultSSHDPostureInterval {
		t.Errorf("interval = %v", r.interval)
	}
	if r := NewSSHDPostureReconciler(incustest.NewMockBackend(), nil, time.Minute); r.interval != time.Minute {
		t.Errorf("interval = %v", r.interval)
	}
}

func containsPrefix(list []string, prefix string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// A marker that cannot be stamped on an already-compliant box is an error
// the pass reports (and retries next time), not a log line.
func TestReconcileBox_MarkFailureOnCompliantBoxIsAnError(t *testing.T) {
	box := newFakeBox(map[string]string{
		sshdpolicy.MainConfigPath: imageDefaultMain,
		sshdpolicy.DropInPath:     managed,
	}, false)
	box.setCfgErr = errors.New("incus unavailable")
	out, err := NewSSHDPostureReconciler(box.backend(), nil, 0).ReconcileBox(context.Background(), "alice-container")
	if err == nil || !strings.Contains(err.Error(), sshdpolicy.MarkerKey) {
		t.Fatalf("want a marker error, got %v", err)
	}
	if !out.Compliant {
		t.Errorf("box is compliant regardless of the marker: %+v", out)
	}
}

// If the marker cannot be stamped, the backfill exemption does not apply:
// the next pass would read the box as never-managed again, so a missing
// drop-in found now is reported, not assumed to be the image default.
func TestReconcileBox_MarkFailureDisablesSilentBackfill(t *testing.T) {
	box := newFakeBox(map[string]string{sshdpolicy.MainConfigPath: imageDefaultMain}, false)
	box.setCfgErr = errors.New("incus unavailable")
	sink := &fakeSink{}
	out, err := NewSSHDPostureReconciler(box.backend(), sink, 0).ReconcileBox(context.Background(), "alice-container")
	if err == nil || !strings.Contains(err.Error(), sshdpolicy.MarkerKey) {
		t.Fatalf("want a marker error, got %v", err)
	}
	if out.Backfilled || out.Finding == nil || len(sink.findings) != 1 {
		t.Fatalf("want a finding and no backfill, got %+v (findings=%d)", out, len(sink.findings))
	}
	if !out.Remediated || !out.Compliant || box.writes[sshdpolicy.DropInPath] != managed {
		t.Errorf("the drop-in must still be re-asserted: %+v writes=%v", out, box.writes)
	}
}

// The pass tallies a box's remediation and finding even when marking it
// also failed, and counts the failure.
func TestReconcileAll_CountsMarkFailureAndStillTalliesOutcome(t *testing.T) {
	box := newFakeBox(map[string]string{sshdpolicy.MainConfigPath: imageDefaultMain}, false)
	box.setCfgErr = errors.New("incus unavailable")
	m := box.backend()
	m.ListContainersFunc = func() ([]incus.ContainerInfo, error) {
		return []incus.ContainerInfo{{Name: "alice-container", State: "Running"}}, nil
	}
	s := NewSSHDPostureReconciler(m, &fakeSink{}, 0).ReconcileAll(context.Background())
	if s.Errors != 1 || s.Remediated != 1 || s.Findings != 1 || s.Backfilled != 0 {
		t.Fatalf("summary = %s", s)
	}
}

// A box's own user can create files in the drop-in directory; the reconciler
// reads at most maxDropIns of them, in name order, and says when it stopped.
func TestReadDropIns_BoundedCount(t *testing.T) {
	tests := []struct {
		name         string
		n            int
		wantRead     int
		wantComplete bool
	}{
		{"exactly the bound is read whole", maxDropIns, maxDropIns, true},
		{"one past the bound is cut", maxDropIns + 1, maxDropIns, false},
		{"far past the bound is cut", maxDropIns + 50, maxDropIns, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{}
			for i := 0; i < tt.n; i++ {
				files[sshdpolicy.DropInDir+"/"+fmt.Sprintf("50-%04d.conf", i)] = "# x\n"
			}
			box := newFakeBox(files, true)
			r := NewSSHDPostureReconciler(box.backend(), nil, 0)
			got, complete := r.readDropIns("alice-container")
			if len(got) != tt.wantRead || complete != tt.wantComplete {
				t.Fatalf("read %d complete=%v, want %d complete=%v", len(got), complete, tt.wantRead, tt.wantComplete)
			}
			// The cut keeps the files sshd reads first.
			for i, d := range got {
				if want := fmt.Sprintf("50-%04d.conf", i); d.Name != want {
					t.Fatalf("drop-in %d = %s, want %s (name order)", i, d.Name, want)
				}
			}
		})
	}
}

// The managed drop-in is always read, even when the directory is cut before
// it: whether it is intact must not depend on how many files sort first.
func TestReadDropIns_AlwaysReadsManagedDropIn(t *testing.T) {
	files := map[string]string{sshdpolicy.DropInPath: managed}
	for i := 0; i < maxDropIns+10; i++ {
		files[sshdpolicy.DropInDir+"/"+fmt.Sprintf("00-%04d.conf", i)] = "# x\n"
	}
	box := newFakeBox(files, true)
	got, complete := NewSSHDPostureReconciler(box.backend(), nil, 0).readDropIns("alice-container")
	if complete {
		t.Fatal("cut directory reported complete")
	}
	if !sshdpolicy.ManagedDropInIntact(got) {
		t.Fatalf("managed drop-in not among the %d read", len(got))
	}
	if len(got) > maxDropIns {
		t.Fatalf("read %d drop-ins, bound is %d", len(got), maxDropIns)
	}
}

// The bound counts read attempts, not successes: entries whose read fails
// still cost an Incus round trip each.
func TestReadDropIns_FailedReadsCountTowardTheBound(t *testing.T) {
	var names []string
	for i := 0; i < maxDropIns+100; i++ {
		names = append(names, fmt.Sprintf("50-%04d.conf", i))
	}
	m := incustest.NewMockBackend()
	m.ListDirFunc = func(string, string) ([]string, error) { return names, nil }
	reads := 0
	m.ReadFileFunc = func(string, string) ([]byte, error) {
		reads++
		return nil, errors.New("is a directory")
	}
	got, complete := NewSSHDPostureReconciler(m, nil, 0).readDropIns("alice-container")
	if reads > maxDropIns {
		t.Fatalf("%d ReadFile calls, bound is %d", reads, maxDropIns)
	}
	if len(got) != 0 || complete {
		t.Fatalf("got %d drop-ins complete=%v, want 0 and incomplete", len(got), complete)
	}
}

// A box with more drop-ins than the reconciler reads cannot be judged
// compliant: a file past the cut, or a file the cut moved past the managed
// one, may be what sshd honours. Fail closed with a finding, whichever side
// of the cut the permissive file is on.
func TestReconcileBox_TooManyDropInsIsNotCompliant(t *testing.T) {
	tests := []struct {
		name  string
		files func() map[string]string
	}{
		{"permissive file sorts before the managed one", func() map[string]string {
			f := map[string]string{
				sshdpolicy.MainConfigPath:           imageDefaultMain,
				sshdpolicy.DropInPath:               managed,
				sshdpolicy.DropInDir + "/00-a.conf": "PasswordAuthentication yes\n",
			}
			for i := 0; i < maxDropIns+10; i++ {
				f[sshdpolicy.DropInDir+"/"+fmt.Sprintf("90-%04d.conf", i)] = "# x\n"
			}
			return f
		}},
		{"permissive file is past the cut", func() map[string]string {
			f := map[string]string{
				sshdpolicy.MainConfigPath:              imageDefaultMain,
				sshdpolicy.DropInPath:                  managed,
				sshdpolicy.DropInDir + "/99-perm.conf": "PasswordAuthentication yes\n",
			}
			for i := 0; i < maxDropIns+10; i++ {
				f[sshdpolicy.DropInDir+"/"+fmt.Sprintf("10-%04d.conf", i)] = "# x\n"
			}
			return f
		}},
		{"only comment files, still past the bound", func() map[string]string {
			f := map[string]string{
				sshdpolicy.MainConfigPath: imageDefaultMain,
				sshdpolicy.DropInPath:     managed,
			}
			for i := 0; i < maxDropIns+10; i++ {
				f[sshdpolicy.DropInDir+"/"+fmt.Sprintf("10-%04d.conf", i)] = "# x\n"
			}
			return f
		}},
	}
	for _, tt := range tests {
		for _, marked := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/marked=%v", tt.name, marked), func(t *testing.T) {
				box := newFakeBox(tt.files(), marked)
				sink := &fakeSink{}
				out, err := NewSSHDPostureReconciler(box.backend(), sink, 0).ReconcileBox(context.Background(), "alice-container")
				if err != nil {
					t.Fatal(err)
				}
				if out.Compliant || out.Backfilled || out.Finding == nil {
					t.Fatalf("want a non-compliant finding, got %+v", out)
				}
				if out.Finding.Severity != pb.ThreatSeverity_THREAT_SEVERITY_HIGH {
					t.Errorf("severity = %v, want HIGH", out.Finding.Severity)
				}
				var sawCount bool
				for _, c := range out.Finding.Evidence.Configs {
					if c.Directive == dropInCountDirective && c.Path == sshdpolicy.DropInDir && !c.Remediated {
						sawCount = true
					}
				}
				if !sawCount {
					t.Errorf("finding does not say the directory was not fully read: %+v", out.Finding.Evidence.Configs)
				}
			})
		}
	}
}

// A set is only complete when every listed drop-in was read and the
// directory itself was either listed or does not exist. Anything else may
// hide the file sshd honours, so the box is never judged compliant (S5).
func TestReadDropIns_UnreadEntryOrDirectoryIsIncomplete(t *testing.T) {
	tests := []struct {
		name         string
		listErr      error
		names        []string
		unreadable   string
		wantComplete bool
	}{
		{"every drop-in read", nil, []string{sshdpolicy.DropInName, "50-a.conf"}, "", true},
		{"missing directory is an empty, complete set", api.StatusErrorf(http.StatusNotFound, "not found"), nil, "", true},
		{"directory is not a directory (a symlink)", errors.New("failed to list: not a directory"), nil, "", false},
		{"directory list fails otherwise", api.StatusErrorf(http.StatusInternalServerError, "boom"), nil, "", false},
		{"one drop-in cannot be read", nil, []string{sshdpolicy.DropInName, "00-a.conf"}, "00-a.conf", false},
		{"an unreadable non-.conf entry does not count", nil, []string{sshdpolicy.DropInName, "README"}, "README", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := incustest.NewMockBackend()
			m.ListDirFunc = func(string, string) ([]string, error) { return tt.names, tt.listErr }
			m.ReadFileFunc = func(_, path string) ([]byte, error) {
				if strings.HasSuffix(path, "/"+tt.unreadable) && tt.unreadable != "" {
					return nil, errors.New("file too large")
				}
				return []byte(managed), nil
			}
			_, complete := NewSSHDPostureReconciler(m, nil, 0).readDropIns("alice-container")
			if complete != tt.wantComplete {
				t.Fatalf("complete = %v, want %v", complete, tt.wantComplete)
			}
		})
	}
}

// A permissive drop-in the reconciler cannot read (for example one padded
// past the per-read cap) must not leave the box looking compliant.
func TestReconcileBox_UnreadableDropInIsNotCompliant(t *testing.T) {
	box := newFakeBox(map[string]string{
		sshdpolicy.MainConfigPath:           imageDefaultMain,
		sshdpolicy.DropInPath:               managed,
		sshdpolicy.DropInDir + "/00-a.conf": "PasswordAuthentication yes\n",
	}, true)
	m := box.backend()
	read := m.ReadFileFunc
	m.ReadFileFunc = func(name, path string) ([]byte, error) {
		if path == sshdpolicy.DropInDir+"/00-a.conf" {
			return nil, errors.New("file too large")
		}
		return read(name, path)
	}
	out, err := NewSSHDPostureReconciler(m, &fakeSink{}, 0).ReconcileBox(context.Background(), "alice-container")
	if err != nil {
		t.Fatal(err)
	}
	if out.Compliant || out.Finding == nil {
		t.Fatalf("want a non-compliant finding, got %+v", out)
	}
}

// A main sshd_config that exists but cannot be read (for example one padded
// past the per-read cap) is not "no OpenSSH server": the box is judged not
// compliant with a HIGH finding, not skipped. Only a missing file skips.
func TestReconcileBox_UnreadableMainConfigIsNotCompliant(t *testing.T) {
	for _, marked := range []bool{true, false} {
		t.Run(fmt.Sprintf("marked=%v", marked), func(t *testing.T) {
			box := newFakeBox(map[string]string{sshdpolicy.DropInPath: managed}, marked)
			m := box.backend()
			read := m.ReadFileFunc
			m.ReadFileFunc = func(name, path string) ([]byte, error) {
				if path == sshdpolicy.MainConfigPath {
					return nil, errors.New("failed to read file: file too large")
				}
				return read(name, path)
			}
			sink := &fakeSink{}
			out, err := NewSSHDPostureReconciler(m, sink, 0).ReconcileBox(context.Background(), "alice-container")
			if err != nil {
				t.Fatal(err)
			}
			if out.Skipped != "" || out.Compliant || out.Backfilled || out.Finding == nil {
				t.Fatalf("want a non-compliant finding, got %+v", out)
			}
			if out.Finding.Severity != pb.ThreatSeverity_THREAT_SEVERITY_HIGH {
				t.Errorf("severity = %v, want HIGH", out.Finding.Severity)
			}
			var saw bool
			for _, c := range out.Finding.Evidence.Configs {
				if c.Path == sshdpolicy.MainConfigPath && c.Directive == mainConfigDirective {
					saw = true
				}
			}
			if !saw {
				t.Errorf("finding does not name the unreadable main config: %+v", out.Finding.Evidence.Configs)
			}
		})
	}
}

// A drop-in directory that exists but cannot be listed fails the whole box
// closed through ReconcileBox, not only in readDropIns.
func TestReconcileBox_FailedDropInListingIsNotCompliant(t *testing.T) {
	box := newFakeBox(map[string]string{
		sshdpolicy.MainConfigPath: imageDefaultMain,
		sshdpolicy.DropInPath:     managed,
	}, true)
	m := box.backend()
	m.ListDirFunc = func(string, string) ([]string, error) {
		return nil, errors.New("failed to list /etc/ssh/sshd_config.d: not a directory")
	}
	out, err := NewSSHDPostureReconciler(m, &fakeSink{}, 0).ReconcileBox(context.Background(), "alice-container")
	if err != nil {
		t.Fatal(err)
	}
	if out.Compliant || out.Finding == nil {
		t.Fatalf("want a non-compliant finding, got %+v", out)
	}
}
