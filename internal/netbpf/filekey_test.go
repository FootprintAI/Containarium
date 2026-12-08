//go:build linux

package netbpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMountDevOf(t *testing.T) {
	const info = `22 1 0:21 / /proc rw,nosuid shared:12 - proc proc rw
29 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
1043 29 0:44 / /merged rw,relatime - overlay overlay rw,lowerdir=/a,upperdir=/b/up,workdir=/b/work
`
	for _, c := range []struct {
		id      uint64
		want    uint32
		wantErr bool
	}{
		{id: 29, want: 259<<20 | 2},
		{id: 1043, want: 44},
		{id: 7, wantErr: true},
	} {
		got, err := mountDevOf(strings.NewReader(info), c.id)
		if c.wantErr {
			if err == nil {
				t.Errorf("mount %d: got %d, want an error", c.id, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("mount %d: got %d, %v; want %d", c.id, got, err, c.want)
		}
	}
	if _, err := mountDevOf(strings.NewReader("29 1 nodevice / / rw - ext4 x rw\n"), 29); err == nil {
		t.Error("a malformed device field was accepted")
	}

	// Mount points and options are tenant-controlled: a line of any length,
	// before the mount or as the mount itself, must not hide it (#4055).
	long := "/" + strings.Repeat("a/", 600000)
	for name, info := range map[string]string{
		"an over-long line before the mount": "5 1 0:9 / " + long + " rw - tmpfs t rw\n" + "29 1 259:2 / / rw - ext4 x rw\n",
		"the mount's own line is over-long":  "29 1 259:2 / " + long + " rw - ext4 x rw\n",
		"no trailing newline":                "29 1 259:2 / / rw - ext4 x rw",
	} {
		if got, err := mountDevOf(strings.NewReader(info), 29); err != nil || got != 259<<20|2 {
			t.Errorf("%s: got %d, %v; want %d", name, got, err, 259<<20|2)
		}
	}
}

// mountinfoWithDev rewrites this process's mountinfo so that the mount holding
// path reports dev (major:minor) as its device.
func mountinfoWithDev(t *testing.T, path, dev string) string {
	t.Helper()
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID, &stx); err != nil || stx.Mask&unix.STATX_MNT_ID == 0 {
		t.Fatalf("statx %s: %v (mask %#x)", path, err, stx.Mask)
	}
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	found := false
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) > 2 && f[0] == fmt.Sprint(stx.Mnt_id) {
			f[2] = dev
			line = strings.Join(f, " ")
			found = true
		}
		out = append(out, line)
	}
	if !found {
		t.Fatalf("mount %d of %s is not in /proc/self/mountinfo", stx.Mnt_id, path)
	}
	p := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(p, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFileIdentityOf(t *testing.T) {
	file := filepath.Join(t.TempDir(), "listed")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	statDev := unix.Major(st.Dev)<<20 | unix.Minor(st.Dev)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	t.Run("the mount reports the same device: matchable", func(t *testing.T) {
		mi := mountinfoWithDev(t, file, fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev)))
		id, err := FileIdentityOf(int(f.Fd()), mi) // #nosec G115 -- an open descriptor
		if err != nil {
			t.Fatal(err)
		}
		if id.Dev != statDev || id.Ino != st.Ino || id.MountDev != statDev || id.Match() != FileMatchable {
			t.Fatalf("identity %+v, want dev %d ino %d on a mount with the same device", id, statDev, st.Ino)
		}
	})
	t.Run("the mount reports another device: not matchable", func(t *testing.T) {
		// What an overlay spanning file systems looks like (#4055): stat gives a
		// per-layer device, the mount (and so the kernel hook) the overlay's.
		mi := mountinfoWithDev(t, file, "0:4095")
		id, err := FileIdentityOf(int(f.Fd()), mi) // #nosec G115 -- an open descriptor
		if err != nil {
			t.Fatal(err)
		}
		if id.Match() != FileNotMatchable || id.MountDev != 4095 || id.Dev != statDev {
			t.Fatalf("identity %+v: a device other than the mount's was not detected", id)
		}
	})
	t.Run("the mount is not listed: keyed, match unknown, not a guess", func(t *testing.T) {
		empty := filepath.Join(t.TempDir(), "mountinfo")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		id, err := FileIdentityOf(int(f.Fd()), empty) // #nosec G115 -- an open descriptor
		if err != nil {
			t.Fatal(err)
		}
		if id.Dev != statDev || id.Ino != st.Ino || id.Match() != FileMatchUnknown || !errors.Is(id.MountErr, ErrMountNotListed) {
			t.Fatalf("identity %+v, want the stat key with the match unknown (ErrMountNotListed)", id)
		}
	})
	t.Run("mountinfo unreadable: keyed, match unknown", func(t *testing.T) {
		id, err := FileIdentityOf(int(f.Fd()), filepath.Join(t.TempDir(), "missing")) // #nosec G115 -- an open descriptor
		if err != nil {
			t.Fatal(err)
		}
		if id.Dev != statDev || id.Ino != st.Ino || id.Match() != FileMatchUnknown || id.MountErr == nil {
			t.Fatalf("identity %+v, want the stat key with the match unknown", id)
		}
	})
}
