//go:build linux

// Command scriptedagent plays a coding agent's client inside a box for the
// agent task trace lane (scripts/agent-trace-e2e.sh, #4384). It is test-only
// and never built into a shipped binary. It makes no model call and needs no
// API key: the "model" is this script.
//
// It does what Claude Code does around a session, and nothing the guardrail
// hook does not see: it reads the managed drop-in the daemon installed, starts
// the hook command that drop-in names, in exec form, as its own direct child,
// for each event, with the event as JSON on stdin, and obeys the answer. A
// Bash tool call runs as `bash -c <command>`, a direct child of this process,
// only after PreToolUse allowed it. So the kernel sees the same process tree a
// real client produces: the client is the parent of every hook start and of
// every tool command.
//
// The session, in order:
//
//	SessionStart
//	prompt 1  UserPromptSubmit, Bash "e2e-p1-tool" (with a secret in an
//	          assignment), Bash that leaves a background process waiting on a
//	          FIFO, PostToolUse for each, PostToolBatch
//	prompt 2  UserPromptSubmit, then a program the client starts itself with
//	          no tool call ("e2e-client-own"), then the FIFO is written so the
//	          background process from prompt 1 starts "e2e-bg-late", then
//	          Bash "e2e-p2-tool", PostToolUse, PostToolBatch
//
// E2E_PROMPT_TEXT is the first prompt's text and E2E_SECRET a value the first
// Bash call carries in an assignment: neither may reach the trace.
//
// The program names are what the lane looks for in the trace. A hook that
// denies, blocks or fails makes this command exit non-zero: the lane must not
// read a trace of a session that did not run as scripted.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// dropIn is the part of the managed settings drop-in a client reads to run
// hooks: for each event, the exec-form command and its arguments.
type dropIn struct {
	Hooks map[string][]struct {
		Hooks []hookCommand `json:"hooks"`
	} `json:"hooks"`
}

type hookCommand struct {
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Timeout int      `json:"timeout"`
}

// hookInput is the event a client sends on the hook's stdin. Field names are
// Claude Code's hook protocol.
type hookInput struct {
	SessionID      string          `json:"session_id"`
	PromptID       string          `json:"prompt_id,omitempty"`
	TranscriptPath string          `json:"transcript_path"`
	CWD            string          `json:"cwd"`
	PermissionMode string          `json:"permission_mode"`
	HookEventName  string          `json:"hook_event_name"`
	Source         string          `json:"source,omitempty"`
	Prompt         string          `json:"prompt,omitempty"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	ToolInput      *bashInput      `json:"tool_input,omitempty"`
	ToolResponse   *bashResponse   `json:"tool_response,omitempty"`
	ToolCalls      []batchToolCall `json:"tool_calls,omitempty"`
}

type bashInput struct {
	Command     string `json:"command"`
	Description string `json:"description"`
}

type bashResponse struct {
	Stdout      string `json:"stdout"`
	Stderr      string `json:"stderr"`
	Interrupted bool   `json:"interrupted"`
	IsImage     bool   `json:"isImage"`
}

// batchToolCall is one call of a PostToolBatch: tool_response is the text
// about to be sent to the model for the call.
type batchToolCall struct {
	ToolName     string    `json:"tool_name"`
	ToolUseID    string    `json:"tool_use_id"`
	ToolInput    bashInput `json:"tool_input"`
	ToolResponse string    `json:"tool_response"`
}

// hookOutput is what a hook may answer.
type hookOutput struct {
	Decision           string `json:"decision"`
	Reason             string `json:"reason"`
	HookSpecificOutput *struct {
		PermissionDecision       string                     `json:"permissionDecision"`
		PermissionDecisionReason string                     `json:"permissionDecisionReason"`
		UpdatedInput             map[string]json.RawMessage `json:"updatedInput"`
	} `json:"hookSpecificOutput"`
}

// Result is printed on stdout at the end, for the lane.
type Result struct {
	SessionID string            `json:"session_id"`
	Prompts   []string          `json:"prompts"`
	ToolCalls []ToolCallResult  `json:"tool_calls"`
	HookRuns  map[string]int    `json:"hook_runs"`
	Outputs   map[string]string `json:"outputs"`
}

// ToolCallResult is one Bash call as it ran.
type ToolCallResult struct {
	ToolUseID string `json:"tool_use_id"`
	PromptID  string `json:"prompt_id"`
	Stdout    string `json:"stdout"`
}

type agent struct {
	hooks   map[string]hookCommand
	session string
	prompt  string
	cwd     string
	pace    time.Duration
	res     Result
}

func main() {
	dropInPath := flag.String("dropin", "/etc/claude-code/managed-settings.d/containarium-guardrail.json", "managed drop-in to read the hook commands from")
	session := flag.String("session", "", "session id (required)")
	prompt1 := flag.String("prompt1", "", "first prompt id (required)")
	prompt2 := flag.String("prompt2", "", "second prompt id (required)")
	work := flag.String("work", "", "working directory, writable by this user (required)")
	pace := flag.Duration("pace", 2*time.Second, "pause between steps, so a concurrent shell interleaves")
	flag.Parse()
	// The two canaries come from the environment, not argv: this process's
	// own start is seen by the kernel too, and its argv is stored.
	promptText, secret := os.Getenv("E2E_PROMPT_TEXT"), os.Getenv("E2E_SECRET")
	if *session == "" || *prompt1 == "" || *prompt2 == "" || *work == "" || secret == "" || promptText == "" {
		log.Fatal("-session, -prompt1, -prompt2, -work, E2E_PROMPT_TEXT and E2E_SECRET are required")
	}
	hooks, err := readDropIn(*dropInPath)
	if err != nil {
		log.Fatal(err)
	}
	a := &agent{hooks: hooks, session: *session, cwd: *work, pace: *pace,
		res: Result{SessionID: *session, HookRuns: map[string]int{}, Outputs: map[string]string{}}}
	if err := a.run(*prompt1, *prompt2, promptText, secret); err != nil {
		log.Fatalf("scripted session failed: %v", err)
	}
	out, err := json.MarshalIndent(a.res, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(out))
}

// readDropIn returns the one exec-form command per event the drop-in names.
func readDropIn(path string) (map[string]hookCommand, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the lane names the managed drop-in
	if err != nil {
		return nil, fmt.Errorf("read the managed drop-in: %w", err)
	}
	var d dropIn
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("parse the managed drop-in: %w", err)
	}
	out := map[string]hookCommand{}
	for ev, groups := range d.Hooks {
		for _, g := range groups {
			for _, h := range g.Hooks {
				if h.Type != "command" || h.Command == "" {
					return nil, fmt.Errorf("drop-in hook for %s is not an exec-form command", ev)
				}
				if _, dup := out[ev]; dup {
					return nil, fmt.Errorf("drop-in names more than one hook for %s", ev)
				}
				out[ev] = h
			}
		}
	}
	for _, ev := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolBatch"} {
		if _, ok := out[ev]; !ok {
			return nil, fmt.Errorf("drop-in has no %s hook", ev)
		}
	}
	return out, nil
}

func (a *agent) run(prompt1, prompt2, promptText, secret string) error {
	fifo := filepath.Join(a.cwd, "bg.fifo")
	done := filepath.Join(a.cwd, "bg.done")
	_ = os.Remove(fifo)
	_ = os.Remove(done)
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		return fmt.Errorf("mkfifo: %w", err)
	}

	if _, err := a.hook("SessionStart", hookInput{Source: "startup"}); err != nil {
		return err
	}
	a.step()

	// ---- prompt 1 ----
	if err := a.submit(prompt1, promptText); err != nil {
		return err
	}
	var batch []batchToolCall
	c1, err := a.bash("toolu_e2e_p1_secret", "/usr/bin/env API_TOKEN="+secret+" /bin/echo e2e-p1-tool")
	if err != nil {
		return err
	}
	batch = append(batch, c1)
	// The background process outlives this call and this prompt: it waits on
	// the FIFO, which is written in prompt 2. Two details keep its tie to the
	// agent followable, and are what the trace documents (guardrail.md, "Exec
	// events in the trace"): the starting shell stays up a second, so the
	// background job's own starts happen while its parent is still the
	// shell, not after it was reparented; and the late program is not the
	// background shell's last command, so the shell forks it rather than
	// replacing itself after being reparented.
	bg := fmt.Sprintf("nohup /bin/sh -c 'read go < %s; /bin/echo e2e-bg-late > %s; exit 0' >/dev/null 2>&1 & /bin/sleep 1", fifo, done)
	c2, err := a.bash("toolu_e2e_p1_background", bg)
	if err != nil {
		return err
	}
	batch = append(batch, c2)
	if err := a.batch(batch); err != nil {
		return err
	}
	a.step()

	// ---- prompt 2 ----
	if err := a.submit(prompt2, "second prompt: run the follow-up check"); err != nil {
		return err
	}
	// A program the client starts on its own, with no tool call, the way a
	// client runs a search or a git status.
	own, err := exec.Command("/bin/echo", "e2e-client-own").Output() // #nosec G204 -- fixed argv
	if err != nil {
		return fmt.Errorf("client's own program: %w", err)
	}
	a.res.Outputs["client-own"] = strings.TrimSpace(string(own))
	a.step()
	if err := release(fifo); err != nil {
		return err
	}
	if err := waitFile(done, 30*time.Second); err != nil {
		return fmt.Errorf("the background process from prompt 1 did not finish: %w", err)
	}
	late, _ := os.ReadFile(done) // #nosec G304 -- our own work file
	a.res.Outputs["bg-late"] = strings.TrimSpace(string(late))
	c3, err := a.bash("toolu_e2e_p2_tool", "/bin/echo e2e-p2-tool")
	if err != nil {
		return err
	}
	if err := a.batch([]batchToolCall{c3}); err != nil {
		return err
	}
	a.step()
	return nil
}

func (a *agent) step() { time.Sleep(a.pace) }

// submit sends a prompt. A blocked prompt is a failed session.
func (a *agent) submit(promptID, text string) error {
	a.prompt = promptID
	a.res.Prompts = append(a.res.Prompts, promptID)
	out, err := a.hook("UserPromptSubmit", hookInput{Prompt: text})
	if err != nil {
		return err
	}
	if out.Decision == "block" {
		return fmt.Errorf("UserPromptSubmit blocked prompt %s: %s", promptID, out.Reason)
	}
	return nil
}

// bash runs one Bash tool call the way a client does: PreToolUse, the command
// (as rewritten by the hook, if it was), PostToolUse.
func (a *agent) bash(toolUseID, command string) (batchToolCall, error) {
	in := bashInput{Command: command, Description: "lane step " + toolUseID}
	out, err := a.hook("PreToolUse", hookInput{ToolName: "Bash", ToolUseID: toolUseID, ToolInput: &in})
	if err != nil {
		return batchToolCall{}, err
	}
	if hs := out.HookSpecificOutput; hs != nil {
		if hs.PermissionDecision == "deny" {
			return batchToolCall{}, fmt.Errorf("PreToolUse denied %s: %s", toolUseID, hs.PermissionDecisionReason)
		}
		if raw, ok := hs.UpdatedInput["command"]; ok {
			if err := json.Unmarshal(raw, &in.Command); err != nil {
				return batchToolCall{}, fmt.Errorf("PreToolUse rewrote %s to a command that is not a string: %w", toolUseID, err)
			}
		}
	}
	cmd := exec.Command("/bin/bash", "-c", in.Command) // #nosec G204 -- the lane's own scripted commands
	cmd.Dir = a.cwd
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return batchToolCall{}, fmt.Errorf("the Bash call %s failed: %w: %s", toolUseID, err, stderr.String())
	}
	resp := bashResponse{Stdout: stdout.String(), Stderr: stderr.String()}
	post, err := a.hook("PostToolUse", hookInput{ToolName: "Bash", ToolUseID: toolUseID, ToolInput: &in, ToolResponse: &resp})
	if err != nil {
		return batchToolCall{}, err
	}
	if post.Decision == "block" {
		return batchToolCall{}, fmt.Errorf("PostToolUse withheld %s: %s", toolUseID, post.Reason)
	}
	a.res.ToolCalls = append(a.res.ToolCalls, ToolCallResult{ToolUseID: toolUseID, PromptID: a.prompt, Stdout: strings.TrimSpace(resp.Stdout)})
	return batchToolCall{ToolName: "Bash", ToolUseID: toolUseID, ToolInput: in, ToolResponse: resp.Stdout}, nil
}

func (a *agent) batch(calls []batchToolCall) error {
	out, err := a.hook("PostToolBatch", hookInput{ToolCalls: calls})
	if err != nil {
		return err
	}
	if out.Decision == "block" {
		return fmt.Errorf("PostToolBatch stopped the turn: %s", out.Reason)
	}
	return nil
}

// hook starts the drop-in's command for the event as a direct child, in exec
// form, with the event on stdin, and reads its answer. Exit 2, or any exit
// but 0, is a failure the client would block on (onFailure "block").
func (a *agent) hook(event string, in hookInput) (hookOutput, error) {
	h := a.hooks[event]
	in.SessionID, in.HookEventName, in.CWD = a.session, event, a.cwd
	in.TranscriptPath = filepath.Join(a.cwd, "transcript.jsonl")
	in.PermissionMode = "default"
	if event != "SessionStart" {
		in.PromptID = a.prompt
	}
	body, err := json.Marshal(in)
	if err != nil {
		return hookOutput{}, err
	}
	timeout := time.Duration(h.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.Command, h.Args...) // #nosec G204 -- the managed drop-in's own command
	cmd.Dir = a.cwd
	cmd.Stdin = bytes.NewReader(body)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	a.res.HookRuns[event]++
	if err != nil {
		return hookOutput{}, fmt.Errorf("hook %s: %w: %s", event, err, strings.TrimSpace(stderr.String()))
	}
	var out hookOutput
	if s := bytes.TrimSpace(stdout.Bytes()); len(s) > 0 {
		if err := json.Unmarshal(s, &out); err != nil {
			return hookOutput{}, fmt.Errorf("hook %s answered with something that is not JSON: %w", event, err)
		}
	}
	return out, nil
}

// release writes the FIFO the background process waits on. It opens without
// blocking, so a reader that is not there yet is retried rather than waited
// on forever.
func release(fifo string) error {
	deadline := time.Now().Add(15 * time.Second)
	for {
		f, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- our own FIFO
		if err == nil {
			_, werr := f.WriteString("go\n")
			cerr := f.Close()
			return errors.Join(werr, cerr)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no reader on %s: %w", fifo, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func waitFile(path string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		if fi, err := os.Stat(path); err == nil && fi.Size() > 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not appear within %s", path, d)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
