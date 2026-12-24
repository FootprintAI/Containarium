package submit

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestGitPusherEgress(t *testing.T) {
	refused := errors.New("refused")
	for name, gate := range map[string]struct {
		cfg []GitConfig
		err error
	}{"refused": {err: refused}, "pinned": {cfg: []GitConfig{{Key: "http.followRedirects", Value: "false"}}}} {
		t.Run(name, func(t *testing.T) {
			var envs [][]string
			stop := errors.New("stop")
			p := &ExecGitPusher{
				Egress: func(context.Context, string) ([]GitConfig, error) { return gate.cfg, gate.err },
				run: func(_ context.Context, env []string, args []string) (string, string, error) {
					for _, a := range args {
						if a == "https://h.example/a/b.git" {
							envs = append(envs, env)
							return "", "", stop
						}
					}
					return "", "", nil
				},
			}
			_, err := p.PushBundle(context.Background(), PushSpec{RemoteURL: "https://h.example/a/b.git", BaseSHA: "abc", HeadSHA: "def"})
			if gate.err != nil {
				if !errors.Is(err, refused) || len(envs) != 0 {
					t.Fatalf("err=%v remoteCalls=%d, want refusal before git", err, len(envs))
				}
				return
			}
			if len(envs) != 1 {
				t.Fatalf("remoteCalls=%d err=%v", len(envs), err)
			}
			env := strings.Join(envs[0], "\n")
			for _, want := range []string{"GIT_CONFIG_COUNT=4", "GIT_CONFIG_KEY_3=http.followRedirects", "GIT_CONFIG_VALUE_3=false"} {
				if !strings.Contains(env, want) {
					t.Errorf("env lacks %s", want)
				}
			}
		})
	}
}
