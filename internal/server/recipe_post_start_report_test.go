package server

import (
	"encoding/base64"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/recipes"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4766: a failed post_start says which step failed and why, without carrying
// a secret into the error or the daemon log.

// stepBoxes fails post_start with a fixed stderr and answers the failed-step
// probe with step.
type stepBoxes struct {
	*fakeRecipeBoxes
	step   int
	stderr string
}

func (b *stepBoxes) ExecWithExitCode(_ string, command []string) (string, string, int, error) {
	if command[0] == "sh" {
		return "", "", b.step, nil
	}
	return "", b.stderr, 1, nil
}

const reportRecipeYAML = `recipes:
  - id: chat
    image: x
    parameters:
      - name: auth_password
        label: Password
        type: password
      - name: api_key
        label: Key
        type: string
      - name: model
        label: Model
        type: string
    post_start:
      - mkdir -p /opt/x
      - |
        # wait for the workspace
        curl -fsS http://127.0.0.1:3080/
`

const (
	testPassword = "hunter2 pa'ss&word"
	testAPIKey   = "plainkeyvalue"
)

func newReportServer(t *testing.T, stderr string) *RecipeServer {
	t.Helper()
	catalog := recipes.New()
	if err := catalog.LoadFromBytes([]byte(reportRecipeYAML)); err != nil {
		t.Fatal(err)
	}
	return &RecipeServer{catalog: catalog, boxes: &stepBoxes{fakeRecipeBoxes: &fakeRecipeBoxes{}, step: 2, stderr: stderr}}
}

// leakyStderr carries each kind of secret a post_start step could print, and
// the values that must not survive.
func leakyStderr() (stderr string, secrets []string) {
	const (
		jwt       = "eyJhbGciOiJIUzI1NiJ9.eyJ0ZW5hbnQiOiJhbGljZSJ9.c2lnbmF0dXJlc2ln"
		hexSecret = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928"
		b64Secret = "Qm9vdH/yYW5kb20rS2V5VjEy"
		skKey     = "sk-proj-abcdefghijklmnopqrstuvwx"
		pemBody   = "MIIEvQIBADANBgkqhkiG"
	)
	enc := url.QueryEscape(testPassword)
	b64 := base64.StdEncoding.EncodeToString([]byte(testPassword))
	stderr = strings.Join([]string{
		"login failed for password " + testPassword,
		"GET http://x/?p=" + enc,
		"header " + b64,
		"rejected " + testAPIKey,
		"gateway said " + jwt,
		"ws token " + hexSecret,
		"generated " + b64Secret,
		"Incorrect key " + skKey,
		"DB_PASSWORD=s3cr3t",
		"dial postgres://app:dbpw@127.0.0.1/db",
		"-----BEGIN RSA PRIVATE KEY-----",
		pemBody,
		"-----END RSA PRIVATE KEY-----",
		"curl: (7) Failed to connect to 127.0.0.1 port 3080",
	}, "\n") + "\n"
	return stderr, []string{testPassword, enc, b64, testAPIKey, jwt, hexSecret, b64Secret, skKey, "s3cr3t", "dbpw", pemBody}
}

func deployReport(t *testing.T, srv *RecipeServer, async bool) (*pb.DeployRecipeResponse, error) {
	t.Helper()
	return srv.DeployRecipe(tenantWithScopes("alice", auth.ScopeContainersWrite), &pb.DeployRecipeRequest{
		RecipeId: "chat", Name: "alice", Async: async,
		Parameters: map[string]string{"auth_password": testPassword, "api_key": testAPIKey, "model": "m1"},
	})
}

func TestDeployRecipe_PostStartFailureNamesStepAndStderrWithoutSecrets(t *testing.T) {
	logs := capturePostStartLog(t)
	stderr, secrets := leakyStderr()
	_, err := deployReport(t, newReportServer(t, stderr), false)
	if status.Code(err) != codes.Internal {
		t.Fatalf("got %v, want Internal", err)
	}
	msg := status.Convert(err).Message()
	for _, want := range []string{
		"post_start failed on alice-container", "exit status 1",
		"step 2 of 2", "curl -fsS http://127.0.0.1:3080/",
		"curl: (7) Failed to connect to 127.0.0.1 port 3080",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
	for _, s := range secrets {
		if strings.Contains(msg, s) {
			t.Errorf("error carries the secret %q:\n%s", s, msg)
		}
		if strings.Contains(logs.String(), s) {
			t.Errorf("log carries the secret %q:\n%s", s, logs.String())
		}
	}
}

// The async path has no caller to answer, so its log names the step. It never
// carries stderr.
func TestDeployRecipe_AsyncPostStartFailureLogsStepNotStderr(t *testing.T) {
	logs := capturePostStartLog(t)
	stderr, secrets := leakyStderr()
	if _, err := deployReport(t, newReportServer(t, stderr), true); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "async post_start failed") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := logs.String()
	if !strings.Contains(got, "step 2 of 2") {
		t.Errorf("log should name the failed step:\n%s", got)
	}
	for _, s := range append(secrets, "Failed to connect") {
		if strings.Contains(got, s) {
			t.Errorf("log carries stderr text %q:\n%s", s, got)
		}
	}
}

func TestPostStartStderrTail(t *testing.T) {
	t.Run("bounded and keeps the end", func(t *testing.T) {
		got := postStartStderrTail(strings.Repeat("filler line\n", 100000)+"the last word\n", nil)
		if len(got) > maxPostStartTailBytes || strings.Count(got, "\n") >= maxPostStartTailLines {
			t.Errorf("tail not bounded: %d bytes", len(got))
		}
		if !strings.HasSuffix(got, "the last word") {
			t.Errorf("tail lost the last line: %q", got)
		}
	})
	t.Run("one huge line is cut", func(t *testing.T) {
		if got := postStartStderrTail(strings.Repeat("é ", 5000)+"end\n", nil); len(got) > maxPostStartTailBytes || !strings.HasSuffix(got, "end") {
			t.Errorf("got %d bytes", len(got))
		}
	})
	// stderr can still be arriving when the exec returns (#4529): a partial
	// last line may be the first half of a secret.
	t.Run("unterminated last line is dropped", func(t *testing.T) {
		if got := postStartStderrTail("ok\npassword is hunt", []string{"hunter2"}); got != "ok" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("multi-line secret", func(t *testing.T) {
		got := postStartStderrTail("saw second-half-of-it\n", []string{"first-half\nsecond-half-of-it"})
		if strings.Contains(got, "second-half") {
			t.Errorf("got %q", got)
		}
	})
	// Encodings common tools print that Go's own encoders do not.
	for _, tc := range []struct{ name, secret, line, leak string }{
		{"JSON without HTML escaping", `pa"ss&word`, `{"error":"bad password pa\"ss&word"}`, "ss&word"},
		{"shell-quoted", testPassword, `+ export CONTAINARIUM_PARAM_AUTH_PASSWORD=` + shellSingleQuote(testPassword), "ss&word"},
		{"shell-quoted without a known name", testPassword, `+ X=` + shellSingleQuote(testPassword), "ss&word"},
		{"lower-case percent-encoding", "a/b=c", "GET /?p=a%2fb%3dc", "a%2f"},
		{"colour code inside the secret", "hunter2", "bad hun\x1b[31mter2", "ter2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := postStartStderrTail(tc.line+"\n", []string{tc.secret})
			if strings.Contains(got, tc.leak) || !strings.Contains(got, postStartRedacted) {
				t.Errorf("got %q", got)
			}
		})
	}
	// stderr ends up on the caller's terminal.
	t.Run("control characters are removed", func(t *testing.T) {
		got := postStartStderrTail("ok \x1b]0;title\x07 \x1b]52;c;aGVsbG8=\x07 bs\x08\x08 \x00\x7f\u009b\x9b\tdone\r\nnext\n", nil)
		for _, r := range got {
			if unicode.IsControl(r) && r != '\n' && r != '\t' {
				t.Errorf("control character %U survives: %q", r, got)
			}
		}
		if !strings.Contains(got, "\tdone") || !strings.HasSuffix(got, "\nnext") {
			t.Errorf("tab or newline lost: %q", got)
		}
	})
	t.Run("ordinary diagnostics survive", func(t *testing.T) {
		const line = "E: Unable to locate package python3-venv in /usr/lib/x86_64-linux-gnu"
		if got := postStartStderrTail(line+"\n", nil); got != line {
			t.Errorf("got %q", got)
		}
	})
}

// stderrSkillBoxes is postStartBoxes whose post_start also prints stderr.
type stderrSkillBoxes struct {
	*postStartBoxes
	stderr string
}

func (b stderrSkillBoxes) ExecWithExitCode(name string, command []string) (string, string, int, error) {
	if len(command) > 0 && command[0] == "sh" {
		return "", "", 1, nil // the failed-step probe
	}
	_, _, code, err := b.postStartBoxes.ExecWithExitCode(name, command)
	return "", b.stderr, code, err
}

// Skill and crew runs store their error in the run record, so it names the
// step and exit status and carries no script output: on the first provision
// and on the re-run of a box left not prepared.
func TestSkillBox_PostStartFailureCarriesNoScriptOutput(t *testing.T) {
	const output = "script output line"
	boxes := newPostStartBoxes(1)
	s, skill := newPostStartSkillServer(t, boxes)
	s.recipes.boxes = stderrSkillBoxes{boxes, output + "\n"}

	for _, run := range []struct {
		name string
		code codes.Code
	}{{"first provision", codes.Internal}, {"re-run", codes.FailedPrecondition}} {
		_, _, _, err := s.provisionBoxOnly(ctxAs("admin", true), skill, "", "", "")
		if status.Code(err) != run.code {
			t.Fatalf("%s: got %v, want %v", run.name, err, run.code)
		}
		msg := status.Convert(err).Message()
		for _, want := range []string{"step 1 of 1 (install-the-runtime)", "exit status 1"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: error lacks %q:\n%s", run.name, want, msg)
			}
		}
		for _, bad := range []string{output, "last stderr lines"} {
			if strings.Contains(msg, bad) {
				t.Errorf("%s: error carries %q:\n%s", run.name, bad, msg)
			}
		}
	}
	if got := boxes.runs(); got != 2 {
		t.Errorf("post_start ran %d time(s), want 2", got)
	}
}

// The built script records the step it is in, and the probe reads it back as
// an exit status (output can arrive late, #4529).
func TestPostStartStepMarker(t *testing.T) {
	recipe := &pb.Recipe{Id: "r", PostStart: []string{"true", "false", "true"}}
	path := t.TempDir() + "/step"
	script := strings.ReplaceAll(buildPostStartScript(recipe, nil, "", recipeWorkspace{}), recipePostStartStepPath, path)
	if err := exec.Command("bash", "-c", script).Run(); err == nil { //nolint:gosec // test-built script
		t.Fatal("script should fail")
	}
	probe := strings.ReplaceAll(postStartStepProbe, recipePostStartStepPath, path)
	err := exec.Command("sh", "-c", probe).Run() //nolint:gosec // test-built script
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 2 {
		t.Fatalf("probe = %v, want exit status 2", err)
	}
}

func TestPostStartScriptSyntaxForBuiltinRecipes(t *testing.T) {
	for _, r := range recipes.GetDefault().List() {
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(buildPostStartScript(r, nil, "", recipeWorkspace{}))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", r.Id, err, out)
		}
	}
}
