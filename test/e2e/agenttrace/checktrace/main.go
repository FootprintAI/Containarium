// Command checktrace checks the agent task trace the lane read back with
// `containarium audit trace` against the session the scripted agent ran
// (scripts/agent-trace-e2e.sh, #4384). Test-only. It prints one "PASS  <name>"
// or "FAIL  <name>: <why>" line per check and exits 1 if any failed, so the
// lane can count the passes.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	agentPath := flag.String("agent", "", "the scripted agent's result JSON")
	sessionPath := flag.String("session", "", "audit trace --json of the session")
	prompt1Path := flag.String("prompt1", "", "audit trace --json of the session's first prompt (--prompt)")
	textPath := flag.String("text", "", "audit trace of the session, table form")
	nonAgent := flag.String("non-agent", "e2e-non-agent", "argument prefix of the concurrent non-agent shell's program")
	var forbid multi
	flag.Var(&forbid, "forbid", "text that must not be in the output; repeatable. Read from the environment variable of this name, so it is not on this command line")
	flag.Parse()

	in, err := load(*agentPath, *sessionPath, *prompt1Path, *textPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "checktrace:", err)
		os.Exit(2)
	}
	in.nonAgent = *nonAgent
	for _, name := range forbid {
		v := os.Getenv(name)
		if v == "" {
			fmt.Fprintf(os.Stderr, "checktrace: -forbid %s: the environment variable is empty\n", name)
			os.Exit(2)
		}
		in.forbid = append(in.forbid, v)
	}
	failed := 0
	for _, r := range run(in) {
		if r.err != nil {
			failed++
			fmt.Printf("FAIL  %s: %v\n", r.name, r.err)
			continue
		}
		fmt.Printf("PASS  %s\n", r.name)
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func load(agentPath, sessionPath, prompt1Path, textPath string) (inputs, error) {
	var in inputs
	read := func(p string) ([]byte, error) {
		if p == "" {
			return nil, fmt.Errorf("-agent, -session, -prompt1 and -text are required")
		}
		return os.ReadFile(p) // #nosec G304 -- the lane's own files
	}
	raw, err := read(agentPath)
	if err != nil {
		return in, err
	}
	if err := json.Unmarshal(raw, &in.agent); err != nil {
		return in, fmt.Errorf("agent result: %w", err)
	}
	raw, err = read(sessionPath)
	if err != nil {
		return in, err
	}
	in.rawJSON = string(raw)
	if in.session, err = parseReport(raw); err != nil {
		return in, err
	}
	raw, err = read(prompt1Path)
	if err != nil {
		return in, err
	}
	if in.prompt1, err = parseReport(raw); err != nil {
		return in, err
	}
	raw, err = read(textPath)
	if err != nil {
		return in, err
	}
	in.text = string(raw)
	return in, nil
}
