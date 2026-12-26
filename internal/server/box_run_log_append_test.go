//go:build !containarium_client

package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// #4620: the run's shell must not truncate the log the spawn already emptied.
// ext4 answers a truncate-then-write with a forced writeout when the file is
// closed, which happens before the run's exit status is written: on a box with a
// busy disk a finished run was still listed as RUNNING for seconds. What the log
// holds when the run's shell opens it therefore has to still be there afterwards.
func TestBoxRunSpawnInner_DoesNotTruncateTheRunsLogs(t *testing.T) {
	for name, structured := range map[string]bool{"combined": false, "structured": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			want := map[string]string{"r1.log": "before\nout\nerr\n"}
			if structured {
				want = map[string]string{"r1.log": "before\nout\n", "r1.stderr.log": "before\nerr\n"}
			}
			for file := range want {
				mustWriteFile(t, filepath.Join(dir, file), "before\n", false)
			}

			cmd := exec.Command("sh", "-c", boxRunSpawnInner(boxRunSpawn{
				dir: dir, name: "r1", command: "echo out; echo err >&2", home: dir, structured: structured,
			}))
			// No allowlisted tool on PATH, so the end probe runs nothing.
			cmd.Env = append(envWithout(os.Environ(), "PATH", "HOME"), "HOME="+dir, "PATH="+hermeticBoxPath(t, &fakeBoxUser{home: dir}))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("run shell: %v: %s", err, out)
			}

			for file, content := range want {
				got, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != content {
					t.Errorf("%s = %q, want %q", file, got, content)
				}
			}
		})
	}
}
