package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	goodBinary  = "#!/bin/sh\necho good\n"
	badBinary   = "#!/bin/sh\necho bad\n"
	otherBinary = "#!/bin/sh\necho other\n"
)

func binarySum(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	writeExecutable(t, p, content)
	s, err := checksumFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func installed(t *testing.T, binaryPath string) string {
	t.Helper()
	b, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func watchLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	return &buf
}

// upgradeHost is a host with goodBinary installed and a sentinel that serves
// the content of *served.
func upgradeHost(t *testing.T) (u *AutoUpdater, served *string) {
	t.Helper()
	setSentinelPublicKeyEnv(t, "")
	setDiscoverySecret(t, "")
	content := goodBinary
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containarium/checksum":
			_, _ = w.Write([]byte(binarySum(t, content)))
		case "/containarium":
			_, _ = w.Write([]byte(content))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	orig := restartAfterSentinelSwap
	restartAfterSentinelSwap = func(*AutoUpdater) {}
	t.Cleanup(func() { restartAfterSentinelSwap = orig })
	bin := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, bin, goodBinary)
	return NewAutoUpdater(srv.URL, bin, time.Hour), &content
}

// watch runs the watchdog of the release just installed to its end.
func watch(t *testing.T, binaryPath string, healthy bool) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !healthy {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	if err := RunUpgradeWatchdog(binaryPath, srv.URL, 30*time.Millisecond, 0, 10*time.Millisecond, true); err != nil {
		t.Fatal(err)
	}
}

func TestAutoUpdateSkipsRolledBackRelease(t *testing.T) {
	logged := watchLog(t)
	ctx := context.Background()
	u, served := upgradeHost(t)
	bin := u.binaryPath

	*served = badBinary
	u.tick(ctx)
	if installed(t, bin) != badBinary {
		t.Fatal("the new release was not installed")
	}
	watch(t, bin, false)
	if installed(t, bin) != goodBinary {
		t.Fatal("not rolled back")
	}

	// The restored daemon is a new process.
	u = NewAutoUpdater(u.sentinelURL, bin, time.Hour)
	for range 3 {
		u.tick(ctx)
	}
	if installed(t, bin) != goodBinary {
		t.Fatal("the rolled-back release was installed again")
	}
	if n := strings.Count(logged.String(), "skipping the release"); n != 1 {
		t.Errorf("skip logged %d times, want once:\n%s", n, logged)
	}

	*served = otherBinary
	u.tick(ctx)
	if installed(t, bin) != otherBinary {
		t.Fatal("a different release was not installed")
	}
	watch(t, bin, true)

	// Another release is installed now; the bad one is still bad.
	*served = badBinary
	u.tick(ctx)
	if installed(t, bin) != otherBinary {
		t.Error("the rolled-back release was installed over a later one")
	}
}

func TestAutoUpdateForceInstallsRolledBackRelease(t *testing.T) {
	ctx := context.Background()
	u, served := upgradeHost(t)
	*served = badBinary
	u.tick(ctx)
	watch(t, u.binaryPath, false)

	changed, err := u.TriggerNow(ctx, false)
	var skipped *rolledBackError
	if changed || !errors.As(err, &skipped) || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("without force: changed=%v err=%v", changed, err)
	}
	if changed, err = u.TriggerNow(ctx, true); !changed || err != nil {
		t.Fatalf("with force: changed=%v err=%v", changed, err)
	}
	watch(t, u.binaryPath, true) // healthy this time
	if _, err := os.Stat(UpgradeRecordPath(u.binaryPath)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("record not removed: %v", err)
	}
	// An operator going back by hand is not a rollback by the watchdog.
	writeExecutable(t, u.binaryPath, goodBinary)
	if changed, err = u.TriggerNow(ctx, false); !changed || err != nil {
		t.Errorf("a release seen healthy is still blocked: changed=%v err=%v", changed, err)
	}
}

// A release has one checksum, whichever way it reaches the host.
func TestRolledBackReleaseAcrossSources(t *testing.T) {
	ctx := context.Background()
	stubRunningVersion(t, "0.50.0")
	stubRestartAfterGitHubSwap(t)
	pointReleasesAt(t, fakeGitHubRelease(t, githubUpgradeBinaryName, badBinary).URL)

	t.Run("sentinel, then GitHub", func(t *testing.T) {
		u, served := upgradeHost(t)
		*served = badBinary
		u.tick(ctx)
		watch(t, u.binaryPath, false)
		var skipped *rolledBackError
		if _, err := runGitHubUpgrade(ctx, u.binaryPath, "", "v0.99.0", false, false); !errors.As(err, &skipped) {
			t.Errorf("err = %v", err)
		}
		if changed, err := runGitHubUpgrade(ctx, u.binaryPath, "", "v0.99.0", true, false); !changed || err != nil {
			t.Errorf("with force: changed=%v err=%v", changed, err)
		}
	})
	t.Run("GitHub, then sentinel", func(t *testing.T) {
		u, served := upgradeHost(t)
		if _, err := runGitHubUpgrade(ctx, u.binaryPath, "", "v0.99.0", false, false); err != nil {
			t.Fatal(err)
		}
		watch(t, u.binaryPath, false)
		*served = badBinary
		u.tick(ctx)
		if installed(t, u.binaryPath) != goodBinary {
			t.Error("the rolled-back release was installed from the sentinel")
		}
	})
}

func TestTriggerUpgradeSaysWhyNothingWasInstalled(t *testing.T) {
	stubRunningVersion(t, "0.50.0")
	stubRestartAfterGitHubSwap(t)
	pointReleasesAt(t, fakeGitHubRelease(t, githubUpgradeBinaryName, badBinary).URL)
	u, served := upgradeHost(t)
	*served = badBinary
	u.tick(context.Background())
	watch(t, u.binaryPath, false)

	s := &ContainerServer{}
	s.SetAutoUpdater(u)
	s.SetBinaryPath(u.binaryPath)
	// A job still running when the test ends would find the real restart in
	// place of the stubs. Cleanups run in reverse order.
	t.Cleanup(func() {
		for busy := true; busy; time.Sleep(time.Millisecond) {
			s.upgradeMu.Lock()
			busy = s.upgradeBusy[s.localBackendID()]
			s.upgradeMu.Unlock()
		}
	})
	for _, tag := range []string{"", "v0.99.0"} {
		resp, err := s.TriggerUpgrade(adminUpgradeCtx(), &pb.TriggerUpgradeRequest{GithubTag: tag})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != "noop" || !strings.Contains(resp.Message, "rolled back") || !strings.Contains(resp.Message, "--force") {
			t.Errorf("tag %q: %+v", tag, resp)
		}
		st, err := s.GetUpgradeStatus(adminUpgradeCtx(), &pb.GetUpgradeStatusRequest{UpgradeId: resp.UpgradeId})
		if err != nil || st.Status != "noop" {
			t.Errorf("tag %q: status %+v, %v", tag, st, err)
		}
	}
	if installed(t, u.binaryPath) != goodBinary {
		t.Error("installed anyway")
	}

	resp, err := s.TriggerUpgrade(adminUpgradeCtx(), &pb.TriggerUpgradeRequest{Force: true})
	if err != nil || resp.Status != "in_progress" {
		t.Fatalf("with force: %+v, %v", resp, err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if b, _ := os.ReadFile(u.binaryPath); string(b) == badBinary {
			break
		}
		if time.Now().After(end) {
			t.Fatal("not installed with force")
		}
	}
}

func TestUpgradeRecordFile(t *testing.T) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	bin := filepath.Join(t.TempDir(), "containariumd")
	path := UpgradeRecordPath(bin)

	recordInstall(bin, b, a)
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v, %v", st, err)
	}
	if got := rolledBackReleases(bin, b); len(got) != 0 {
		t.Errorf("while it is installed: %v", got)
	}
	if got := rolledBackReleases(bin, c); len(got) != 0 {
		t.Errorf("after another binary was put there: %v", got)
	}
	// Rolled back, and a second release straight after, also rolled back.
	recordInstall(bin, c, a)
	if got := rolledBackReleases(bin, a); !slices.Equal(got, []string{b, c}) {
		t.Errorf("got %v, want both", got)
	}
	recordInstall(bin, a, a)
	if got := rolledBackReleases(bin, a); slices.Contains(got, a) {
		t.Error("a forced reinstall of the same binary counts as rolled back")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(bin), ".*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	var r upgradeRecord
	for i := range maxRolledBack + 5 {
		r.Installed, r.Replaced = strings.Repeat("0", 60)+string(rune('a'+i%6))+string(rune('a'+i/36))+string(rune('0'+i%10))+"f", a
		r.settle(a)
	}
	if len(r.RolledBack) > maxRolledBack {
		t.Errorf("the list grows to %d", len(r.RolledBack))
	}
}

// A record that cannot be used must not hold back updates.
func TestDamagedUpgradeRecord(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, path string){
		"empty":              func(t *testing.T, p string) { writeExecutable(t, p, "") },
		"cut off":            func(t *testing.T, p string) { writeExecutable(t, p, `{"installed":"aaaa`) },
		"malformed checksum": func(t *testing.T, p string) { writeExecutable(t, p, `{"rolled_back":["x"]}`) },
		"unreadable": func(t *testing.T, p string) {
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			logged := watchLog(t)
			u, served := upgradeHost(t)
			damage(t, UpgradeRecordPath(u.binaryPath))
			for range 3 {
				_ = rolledBackReleases(u.binaryPath, binarySum(t, goodBinary))
			}
			if n := strings.Count(logged.String(), "WARNING: ignoring"); n != 1 {
				t.Errorf("logged %d times, want once:\n%s", n, logged)
			}
			*served = otherBinary
			u.tick(context.Background())
			if installed(t, u.binaryPath) != otherBinary {
				t.Error("the update was not installed")
			}
			watch(t, u.binaryPath, true)
		})
	}
}

func TestAutoUpdateTestInterval(t *testing.T) {
	if u := NewAutoUpdater("", "", 5*time.Minute); u.firstDelay != 2*time.Minute || u.interval != 5*time.Minute {
		t.Errorf("defaults: %s, %s", u.firstDelay, u.interval)
	}
	for _, v := range []string{"1ns", "999ms", "-3s", "x"} {
		t.Setenv("CONTAINARIUM_AUTO_UPDATE_TEST_INTERVAL", v)
		if u := NewAutoUpdater("", "", 5*time.Minute); u.firstDelay != 2*time.Minute || u.interval != 5*time.Minute {
			t.Errorf("%s: %s, %s, want the defaults", v, u.firstDelay, u.interval)
		}
	}
	t.Setenv("CONTAINARIUM_AUTO_UPDATE_TEST_INTERVAL", "3s")
	if u := NewAutoUpdater("", "", 5*time.Minute); u.firstDelay != 3*time.Second || u.interval != 3*time.Second {
		t.Errorf("set: %s, %s", u.firstDelay, u.interval)
	}
}

// The signature is checked before the record (#4573): an answer this host
// refuses neither counts as a rolled-back release nor is installed by force.
func TestRolledBackReleaseAndRequiredSignature(t *testing.T) {
	ctx := context.Background()
	u, served := upgradeHost(t)
	bin := u.binaryPath
	*served = badBinary
	u.tick(ctx)
	watch(t, bin, false)
	_ = rolledBackReleases(bin, binarySum(t, goodBinary))
	record := installed(t, UpgradeRecordPath(bin))

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containarium/checksum" {
			auth.SignSentinelResponseEd25519(w, priv, []byte(binarySum(t, *served)))
			_, _ = w.Write([]byte(binarySum(t, *served)))
			return
		}
		_, _ = w.Write([]byte(*served))
	}))
	t.Cleanup(signed.Close)
	u.SetVerifier(auth.NewSentinelVerifier(pub, nil), true)

	var skipped *rolledBackError
	for _, force := range []bool{false, true} {
		changed, err := u.TriggerNow(ctx, force)
		if changed || err == nil || errors.As(err, &skipped) || !strings.Contains(err.Error(), "signature") {
			t.Errorf("unsigned, force=%v: changed=%v err=%v", force, changed, err)
		}
	}
	s := &ContainerServer{}
	s.SetAutoUpdater(u)
	if why := s.rolledBackUpgrade(ctx, ""); why != "" {
		t.Errorf("unsigned answer reported as rolled back: %s", why)
	}
	if got := installed(t, UpgradeRecordPath(bin)); got != record || installed(t, bin) != goodBinary {
		t.Errorf("a refused answer changed the host; record %s", got)
	}

	u.sentinelURL = signed.URL
	if _, err := u.TriggerNow(ctx, false); !errors.As(err, &skipped) {
		t.Errorf("signed: err = %v, want the skip", err)
	}
	if s.rolledBackUpgrade(ctx, "") == "" {
		t.Error("signed answer not reported as rolled back")
	}
	if changed, err := u.TriggerNow(ctx, true); !changed || err != nil {
		t.Errorf("signed, with force: changed=%v err=%v", changed, err)
	}
}

// A second upgrade can start as soon as the first is healthy, and .old is then
// its rollback binary. So .old must be moved first, and the record, which
// needs a checksum of the whole binary, only after that.
func TestWatchdogMovesOldBeforeTheRecord(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "containariumd")
	writeExecutable(t, bin, goodBinary)
	writeExecutable(t, bin+".old", otherBinary)
	// The watchdog stops at this pipe until the test writes to it.
	pipe := UpgradeRecordPath(bin)
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	done := make(chan error, 1)
	go func() { done <- RunUpgradeWatchdog(bin, srv.URL, 5*time.Second, 0, 10*time.Millisecond, true) }()

	var w *os.File
	for end := time.Now().Add(5 * time.Second); w == nil; time.Sleep(time.Millisecond) {
		var err error
		// Fails until the watchdog has opened the other end.
		if w, err = os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0); err != nil && time.Now().After(end) {
			t.Fatalf("the watchdog did not read the record: %v", err)
		}
	}
	if _, err := os.Stat(bin + ".prev"); err != nil {
		t.Errorf(".old not moved yet when the record is read: %v", err)
	}
	_, _ = w.WriteString("{}")
	_ = w.Close()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
