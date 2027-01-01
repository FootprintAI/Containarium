package submit

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// trace2Event is the part of a GIT_TRACE2_EVENT line this test reads.
type trace2Event struct {
	Event string   `json:"event"`
	Argv  []string `json:"argv"`
}

// TestGitPusher_RealGit_StartsNoBackgroundMaintenance (#4850): `git fetch`
// ends by starting `git maintenance run --auto --detach`. From git 2.54 on
// that repacks a repository holding two small packs, which is what PushBundle
// has after its two fetches, and the repack deletes empty objects/xx
// directories while later steps are creating files in them. No git command
// run in the temporary repository may start it.
//
// It asserts on git's own trace rather than on the failure, which needs a
// directory to vanish between two system calls.
func TestGitPusher_RealGit_StartsNoBackgroundMaintenance(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	originDir := filepath.Join(root, "origin.git")
	workDir := filepath.Join(root, "work")
	testGit(t, root, "init", "--bare", "-q", originDir)
	testGit(t, root, "init", "-q", "-b", "main", workDir)
	testGit(t, workDir, "commit", "-q", "--allow-empty", "-m", "base")
	baseSHA := testGit(t, workDir, "rev-parse", "HEAD")
	testGit(t, workDir, "push", "-q", originDir, "main")
	testGit(t, workDir, "commit", "-q", "--allow-empty", "-m", "agent change")
	headSHA := testGit(t, workDir, "rev-parse", "HEAD")
	bundlePath := filepath.Join(root, "out.bundle")
	testGit(t, workDir, "bundle", "create", bundlePath, baseSHA+"..HEAD")

	tests := []struct {
		name string
		push func(p *ExecGitPusher) error
	}{
		{"PushBundle", func(p *ExecGitPusher) error {
			_, err := p.PushBundle(context.Background(), PushSpec{
				BundlePath: bundlePath, BaseSHA: baseSHA, HeadSHA: headSHA, RemoteURL: originDir,
				Credential: "unused", RunID: "run-maintenance-4850", IssueNumber: 9, Title: "Files",
				Files:        []File{{Path: "proof.json", Content: []byte("{}\n")}},
				FilesMessage: "Add Proof Pack",
			})
			return err
		}},
		{"PushFiles", func(p *ExecGitPusher) error {
			_, err := p.PushFiles(context.Background(), FilesSpec{
				RemoteURL: originDir, Credential: "unused", BaseBranch: "main", HeadBranch: "agent/files",
				Files: []ChangeFile{{Path: "a.txt", Content: "a\n"}}, Message: "Add a.txt",
			})
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			traceFile := filepath.Join(t.TempDir(), "trace")
			traced := func(ctx context.Context, env []string, args []string) (string, string, error) {
				// A push to a local path also runs receive-pack in the
				// remote, whose maintenance is not this package's.
				if !contains(args, "push") {
					env = append(append([]string(nil), env...), "GIT_TRACE2_EVENT="+traceFile)
				}
				return realGitRun(ctx, env, args)
			}
			if err := tc.push(&ExecGitPusher{run: traced}); err != nil {
				t.Fatal(err)
			}

			f, err := os.Open(traceFile) // #nosec G304 -- test-only path under t.TempDir().
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			fetches := 0
			lines := bufio.NewScanner(f)
			for lines.Scan() {
				var ev trace2Event
				if err := json.Unmarshal(lines.Bytes(), &ev); err != nil {
					t.Fatalf("trace line %q: %v", lines.Text(), err)
				}
				if ev.Event == "start" && contains(ev.Argv, "fetch") {
					fetches++
				}
				if ev.Event == "child_start" && (contains(ev.Argv, "maintenance") || contains(ev.Argv, "gc")) {
					t.Errorf("git started background maintenance: %v", ev.Argv)
				}
			}
			if err := lines.Err(); err != nil {
				t.Fatal(err)
			}
			if fetches == 0 {
				t.Error("no fetch in the trace, so it proves nothing")
			}
		})
	}
}
