package submit

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// GitConfig is one git setting, passed through the environment.
type GitConfig struct{ Key, Value string }

// EgressFunc refuses a remote git must not contact, or returns the settings
// to contact it with.
type EgressFunc func(ctx context.Context, remoteURL string) ([]GitConfig, error)

// gated applies p.Egress to remoteURL and returns env extended with its
// settings.
func (p *ExecGitPusher) gated(ctx context.Context, env []string, remoteURL string) ([]string, error) {
	if p.Egress == nil {
		return env, nil
	}
	cfg, err := p.Egress(ctx, remoteURL)
	if err != nil {
		return nil, fmt.Errorf("submit: %w", err)
	}
	const countKey = "GIT_CONFIG_COUNT="
	n, out := 0, make([]string, 0, len(env)+2*len(cfg)+1)
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, countKey); ok {
			if n, err = strconv.Atoi(v); err != nil {
				return nil, fmt.Errorf("submit: %s%q: %w", countKey, v, err)
			}
			continue
		}
		out = append(out, e)
	}
	for _, c := range cfg {
		out = append(out, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", n, c.Key), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", n, c.Value))
		n++
	}
	return append(out, countKey+strconv.Itoa(n)), nil
}
