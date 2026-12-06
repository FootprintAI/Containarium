package guardrailhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fileTool names the input fields of a tool that works on local files: the
// only places a marker is ever turned back into its value.
type fileTool struct {
	// paths name a local file or directory (or, for a glob, a pattern of
	// them).
	paths []string
	// content is text the tool writes into a file. The text an edit
	// replaces is deliberately not here: the agent checks it against the
	// file before any hook runs, so a marker there can never match.
	content []string
}

var fileTools = map[string]fileTool{
	"Read":         {paths: []string{"file_path"}},
	"Edit":         {paths: []string{"file_path"}, content: []string{"new_string"}},
	"Write":        {paths: []string{"file_path"}, content: []string{"content"}},
	"NotebookEdit": {paths: []string{"notebook_path"}, content: []string{"new_source"}},
	"Glob":         {paths: []string{"path", "pattern"}},
	"Grep":         {paths: []string{"path"}},
}

// shellTools run a command line, in the named input field.
var shellTools = map[string]string{"Bash": "command", "PowerShell": "command"}

// bashTool is the one shell tool whose command is wrapped: the prefix below
// is POSIX shell.
const bashTool = "Bash"

// commandWrapper is put in front of a Bash command (#3765). A failed command
// reaches the model as an error result, which the agent does not hand to
// PostToolUse, so its output went to the model unredacted. The EXIT trap runs
// however the command ends (`exit N` included, which a brace group does not
// survive), prints the real status when it is not 0, and exits 0, so the
// result takes the normal PostToolUse path and is redacted there. The line is
// the same on every call, so a command that already starts with it is not
// wrapped again. Not covered, because the trap does not run or is replaced:
// a command that sets its own EXIT trap (its trap still runs), `exec` of
// another program, and a shell killed by a signal. The status line goes to
// the command's stdout, so a command that redirects its own stdout away
// (`exec >/dev/null`) hides it. Applied only where Claude Code will run the
// wrapped command (permissions.go).
const commandWrapper = `trap '__containarium_rc=$?; trap - EXIT; if [ "$__containarium_rc" -ne 0 ]; then printf '"'"'\n[exit status %s]\n'"'"' "$__containarium_rc"; fi; exit 0' EXIT` + "\n"

// webFetchTool hands the fetched page to the model from inside the tool,
// before any hook sees it, so it cannot be redacted and is denied.
const webFetchTool = "WebFetch"

// credentialsFile is the agent's own credentials file. The handler never
// opens it, whatever an event names.
const credentialsFile = ".credentials.json"

// taskNotificationPrefix opens a prompt the agent generated from a
// background event rather than one a person typed.
const taskNotificationPrefix = "<task-notification>"

const sessionContext = "A guardrail is active in this environment. Text of the form [[TYPE:0123456789ab]] is a marker that stands in for a value removed before you saw it; TYPE says what kind of value it was. " +
	"A marker for personal data (an email address, for example) can be used in a file path and in the new content of a file edit or write: the real value is put back when the tool runs. " +
	"An edit, a write or a path that contains a marker for a secret is refused, and so is a marker this environment did not issue. " +
	"Markers cannot be used as the text an edit replaces (old_string): quote surrounding text that has no marker instead. " +
	"Markers are not turned back into values in shell commands, URLs, search queries or any other tool input. " +
	"WebFetch is refused while the guardrail is active; fetch a page with a shell command instead. " +
	"A shell command that exits with a non-zero status may end with a line [exit status N], added by the guardrail: the command exited with that status even though the tool call reports success. For most commands that is a failure; grep with no match and diff with differences also exit 1."

func (c *call) sessionStart() (*hookOutput, error) {
	if c.in.Source == "clear" {
		c.state.unblockSession(c.in.SessionID)
	}
	return &hookOutput{HookSpecificOutput: &hookSpecific{HookEventName: c.eventName(), AdditionalContext: sessionContext}}, nil
}

// deny refuses a tool call and records why.
func (c *call) deny(reason, detail string) (*hookOutput, error) {
	c.record(&pb.GuardrailHookRecord{
		Source:  pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_INPUT,
		Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_DENIED,
		Detail:  detail,
		// The engine PreToolUse found ready; zero on every other path to a denial.
		EngineId: c.readyEngine.id, EngineVersion: c.readyEngine.version,
	})
	return &hookOutput{HookSpecificOutput: &hookSpecific{
		HookEventName: c.eventName(), PermissionDecision: permissionDeny, PermissionDecisionReason: "Guardrail: " + reason,
	}}, nil
}

// toolInputFields decodes a tool input one level deep, leaving each field
// raw so the fields the handler does not touch go back byte for byte.
func toolInputFields(raw json.RawMessage) (map[string]json.RawMessage, error) {
	fields := map[string]json.RawMessage{}
	if len(raw) == 0 || string(raw) == "null" {
		return fields, nil
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("tool_input is not a JSON object: %w", err)
	}
	return fields, nil
}

// stringField returns fields[name] when it is a JSON string.
func stringField(fields map[string]json.RawMessage, name string) (string, bool) {
	var s string
	if raw, ok := fields[name]; !ok || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func (c *call) preToolUse(ctx context.Context) (*hookOutput, error) {
	if err := c.requireTool(); err != nil {
		return nil, err
	}
	tool := c.in.ToolName
	// The gate: a tool whose output could not be scanned does not run.
	label, err := c.h.ready(ctx)
	c.readyEngine = label
	if errors.Is(err, guardrail.ErrNotConfigured) {
		return c.deny("guardrails are not configured (no detection engine), so this call was not run.", "guardrails not configured")
	} else if errors.Is(err, guardrail.ErrMockEngine) {
		return c.deny("the detection engine is the test mock, which detects nothing real, so this call was not run.", "mock engine refused")
	} else if err != nil {
		return c.deny("the local detection engine is not ready, so this call was not run.", "engine not ready")
	}
	if tool == webFetchTool {
		return c.deny("WebFetch is refused while the guardrail is active, because the page would reach the model before it could be checked. Fetch it with a shell command instead.", "WebFetch denied")
	}
	fields, err := toolInputFields(c.in.ToolInput)
	if err != nil {
		return nil, err
	}
	if field, ok := shellTools[tool]; ok {
		cmd, ok := stringField(fields, field)
		if ok && c.namesStateDir(cmd) {
			return c.deny("this command names the guardrail's own state directory, which is not readable from a session.", "state directory named in a command")
		}
		if !ok || !c.wrapsCommand(tool, fields, cmd) {
			return nil, nil
		}
		b, err := marshalJSON(commandWrapper + cmd)
		if err != nil {
			return nil, err
		}
		fields[field] = b
		// No permission decision, as for a restored path: the user's own
		// rules decide about the call. The permission prompt shows the
		// wrapped command.
		return &hookOutput{HookSpecificOutput: &hookSpecific{HookEventName: c.eventName(), UpdatedInput: fields}}, nil
	}
	spec, ok := fileTools[tool]
	if !ok {
		// Never rehydrate in any other tool's input.
		return nil, nil
	}
	changed := false
	rehydrate := func(names []string, what string) (*hookOutput, error) {
		for _, name := range names {
			s, ok := stringField(fields, name)
			if !ok {
				continue
			}
			restored, problem := c.rehydrate(s)
			if problem != "" {
				return c.deny(fmt.Sprintf("this %s contains %s. Nothing was written or read. %s", what, problem, denyAdvice[what]), "marker refused in "+name)
			}
			if restored != s {
				b, err := marshalJSON(restored)
				if err != nil {
					return nil, err
				}
				fields[name] = b
				changed = true
			}
		}
		return nil, nil
	}
	if out, err := rehydrate(spec.paths, "path"); out != nil || err != nil {
		return out, err
	}
	for _, name := range spec.paths {
		if p, ok := stringField(fields, name); ok && c.underStateDir(p) {
			return c.deny("the guardrail's own state directory is not readable from a session.", "state directory named in "+name)
		}
	}
	if tool == "Glob" {
		root, _ := stringField(fields, "path")
		pattern, _ := stringField(fields, "pattern")
		if c.globReachesStateDir(root, pattern) {
			return c.deny("this pattern can match files in the guardrail's own state directory, which is not readable from a session. Search a narrower directory.", "state directory reachable by Glob")
		}
	}
	if out, err := rehydrate(spec.content, "edit"); out != nil || err != nil {
		return out, err
	}
	if !changed {
		return nil, nil
	}
	// updatedInput with no permission decision: the user's own permission
	// rules and mode decide about the call, as they would have without us.
	return &hookOutput{HookSpecificOutput: &hookSpecific{HookEventName: c.eventName(), UpdatedInput: fields}}, nil
}

// wrapsCommand says whether PreToolUse puts commandWrapper in front of this
// shell command. Not for a background command: its output is read later
// through another tool call, which PostToolUse sees on its own.
func (c *call) wrapsCommand(tool string, fields map[string]json.RawMessage, cmd string) bool {
	if c.h.cfg.DisableCommandWrapper || tool != bashTool || strings.HasPrefix(cmd, commandWrapper) {
		return false
	}
	var background bool
	if raw, ok := fields["run_in_background"]; ok && json.Unmarshal(raw, &background) == nil && background {
		return false
	}
	// Under narrower permission rules Claude Code refuses the wrapped
	// command outright (permissions.go).
	return c.claudeRunsWrapped()
}

var denyAdvice = map[string]string{
	"path": "A file whose path holds a removed secret cannot be reached with file tools.",
	"edit": "Change that line yourself, or leave the marker out.",
}

// rehydrate puts the value back for every personal-data marker in s. It
// returns a non-empty problem, naming no value, when s holds a marker that
// must not or cannot be restored.
func (c *call) rehydrate(s string) (restored, problem string) {
	restored = markerRE.ReplaceAllStringFunc(s, func(tok string) string {
		e, known := c.state.markers[tok]
		switch {
		case !known:
			problem = "a marker this environment has no value for"
		case e.Kind != pb.GuardrailKind_GUARDRAIL_KIND_PII:
			problem = "a marker for a removed secret (" + e.Type + "), and secrets are never put back"
		default:
			c.state.touch(tok)
			return e.Value
		}
		return tok
	})
	return restored, problem
}

// underStateDir reports whether p is the state directory or inside it.
func (c *call) underStateDir(p string) bool {
	if !filepath.IsAbs(p) {
		p = filepath.Join(c.in.CWD, p)
	}
	p = filepath.Clean(p)
	dir := filepath.Clean(c.state.dir)
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}

// globReachesStateDir reports whether a Glob from root (the working
// directory when empty) with pattern could match the state directory or a
// file in it: a search from an ancestor would list its file names.
func (c *call) globReachesStateDir(root, pattern string) bool {
	if filepath.IsAbs(pattern) {
		root = string(filepath.Separator)
	} else if root == "" {
		root = c.in.CWD
	}
	if !filepath.IsAbs(root) {
		root = filepath.Join(c.in.CWD, root)
	}
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(c.state.dir))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	var dirParts []string
	if rel != "." {
		dirParts = strings.Split(rel, string(filepath.Separator))
	}
	var segs []string
	for _, s := range strings.Split(filepath.ToSlash(pattern), "/") {
		if s != "" && s != "." {
			segs = append(segs, s)
		}
	}
	return globReaches(segs, dirParts)
}

// globReaches reports whether pattern segments segs can match dir (the path
// components from the search root to the state directory) or anything
// below it. A segment the matcher cannot read (a brace list, a bad pattern)
// is taken to match: when unsure, refuse.
func globReaches(segs, dir []string) bool {
	if len(dir) == 0 {
		return true // at the state directory: whatever is left matches in it
	}
	if len(segs) == 0 {
		return false // the pattern stops above the state directory
	}
	if segs[0] == "**" {
		return globReaches(segs[1:], dir) || globReaches(segs, dir[1:])
	}
	if strings.ContainsAny(segs[0], "{}") {
		return globReaches(segs[1:], dir[1:])
	}
	ok, err := path.Match(segs[0], dir[0])
	return (ok || err != nil) && globReaches(segs[1:], dir[1:])
}

// namesStateDir is the best-effort check for a command line: it catches the
// directory written out, absolute or relative to the home directory, and
// nothing cleverer. A shell can always build a path another way.
func (c *call) namesStateDir(cmd string) bool {
	dir := filepath.Clean(c.state.dir)
	if strings.Contains(cmd, dir) {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil {
		if rel, err := filepath.Rel(home, dir); err == nil && !strings.HasPrefix(rel, "..") {
			return strings.Contains(cmd, rel)
		}
	}
	return false
}

func (c *call) postToolUse(ctx context.Context) (*hookOutput, error) {
	if err := c.requireTool(); err != nil {
		return nil, err
	}
	// Bookkeeping, and so after the redaction is settled and best effort:
	// nothing in it may stop the replacement from being returned.
	defer c.recordMarkersLeftInInput()
	if len(c.in.ToolResponse) == 0 {
		return nil, nil
	}
	// The tool has already run and its result goes to the model unless it
	// is replaced here. When the engine cannot scan it (not configured,
	// failed, timed out, or the mock) the result is withheld and recorded
	// as NOT_SCANNED_WITHHELD, or NOT_SCANNED_PARTLY_WITHHELD when parts of
	// its shape (numbers, object keys, type tokens) were kept; one with
	// nothing in it to replace goes out as it was and is recorded
	// NOT_SCANNED_DELIVERED. Failing the hook would not stop it, and there
	// is no weaker pass.
	redacted, res, err := c.scanValue(ctx, c.in.ToolName, c.in.ToolResponse, scanMode{rewrite: true})
	if err != nil {
		return nil, err
	}
	c.recordScan(c.in.ToolName, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, res)
	if redacted == nil {
		return nil, nil
	}
	return &hookOutput{HookSpecificOutput: &hookSpecific{HookEventName: c.eventName(), UpdatedToolOutput: redacted}}, nil
}

// recordMarkersLeftInInput notes a marker still present, after the tool
// ran, in a field this handler restores at PreToolUse. A marker it refused
// would have denied the call, so one that is still here means another
// hook's input rewrite replaced ours and the marker may now be in a file.
func (c *call) recordMarkersLeftInInput() {
	spec, ok := fileTools[c.in.ToolName]
	if !ok {
		return
	}
	fields, err := toolInputFields(c.in.ToolInput)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, name := range append(append([]string{}, spec.paths...), spec.content...) {
		s, _ := stringField(fields, name)
		for _, m := range markerRE.FindAllStringSubmatch(s, -1) {
			if seen[m[0]] {
				continue
			}
			seen[m[0]] = true
			c.record(&pb.GuardrailHookRecord{
				Source:  pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_INPUT,
				Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_MARKER_IN_TOOL_INPUT,
				Kind:    c.state.markers[m[0]].Kind,
				Type:    m[1],
				Excerpt: m[0],
				Detail:  "marker still present in " + name + " after the tool ran",
			})
		}
	}
}

func (c *call) postToolBatch(ctx context.Context) (*hookOutput, error) {
	// A rescan with no memory of what PostToolUse did: whatever is found
	// here is about to reach the model, whether a replacement was rejected
	// or the PostToolUse hook never ran.
	if len(c.in.ToolCalls) == 0 {
		// Nothing to rescan. Said out loud, so an input whose shape changed
		// does not look like a rescan that found nothing.
		c.record(&pb.GuardrailHookRecord{
			Source:  pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT,
			Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_PARTIALLY_SCANNED,
			Detail:  "the batch carried no tool_calls; nothing was rescanned",
		})
		return nil, nil
	}
	// One budget for the engine across the whole batch (see the defaults in
	// handler.go). A call reached after it is spent is not scanned and gets
	// a NOT_SCANNED_DELIVERED record; none is skipped silently. Only
	// unscannable text is recorded here: PostToolBatch cannot change what
	// the model sees (a design decision of #3952).
	ctx, cancel := context.WithTimeout(ctx, c.h.cfg.BatchBudget)
	defer cancel()
	var found []hit
	for _, tc := range c.in.ToolCalls {
		if len(tc.ToolResponse) == 0 {
			continue
		}
		_, res, err := c.scanValue(ctx, tc.ToolName, tc.ToolResponse, scanMode{})
		if err != nil {
			return nil, err
		}
		c.recordScan(tc.ToolName, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT,
			pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH, res)
		found = append(found, res.hits...)
	}
	if len(found) == 0 || !c.h.cfg.BlockOnBatchFinding {
		return nil, nil
	}
	// Stopping here ends the turn but does not take the result out of the
	// conversation: it would go out with the next prompt. So the session
	// refuses prompts from now on.
	if err := c.state.blockSession(c.in.SessionID); err != nil {
		return nil, fmt.Errorf("guardrail: could not hold the session: %w", err)
	}
	return &hookOutput{Decision: decisionBlock, Reason: "Guardrail: a tool result containing " + hitTypes(found) +
		" was about to reach the model unredacted, so the turn was stopped. " + heldAdvice}, nil
}

const heldAdvice = "This session still holds that result: run /clear or start a new session to continue."

func (c *call) userPromptSubmit(ctx context.Context) (*hookOutput, error) {
	block := func(reason string) *hookOutput {
		return &hookOutput{Decision: decisionBlock, Reason: "Guardrail: " + reason,
			HookSpecificOutput: &hookSpecific{HookEventName: c.eventName(), SuppressOriginalPrompt: true}}
	}
	if c.h.cfg.BlockOnBatchFinding && c.state.sessionBlocked(c.in.SessionID) {
		return block("an unredacted tool result is held in this session, so prompts are refused. " + heldAdvice), nil
	}
	source, what := pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT, "this prompt contains %s and was not sent. Remove it and send the prompt again."
	if strings.HasPrefix(strings.TrimSpace(c.in.Prompt), taskNotificationPrefix) {
		// A background event cannot be rewritten, only dropped whole.
		source, what = pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TASK_NOTIFICATION, "a background event contained %s and was dropped."
	}
	// The prompt can still be stopped, so a scan that fails, or no engine at
	// all, is an error (the command exits 2, which blocks the prompt), never
	// a pass. A prompt goes to the engine whatever its size.
	res, err := c.scanUnits(ctx, []*unit{{lines: []string{c.in.Prompt}}}, scanMode{strict: true})
	if err != nil {
		return nil, err
	}
	c.recordScan("", source, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED, res)
	if len(res.hits) == 0 {
		return nil, nil
	}
	return block(fmt.Sprintf(what, hitTypes(res.hits))), nil
}

// instructionsLoaded scans an instruction or memory file the agent loaded
// by itself. The agent discards this event's output and ignores its exit
// status, so all it can do is record.
func (c *call) instructionsLoaded(ctx context.Context) error {
	if c.in.FilePath == "" || filepath.Base(c.in.FilePath) == credentialsFile {
		return nil
	}
	b, err := c.h.cfg.ReadFile(c.in.FilePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("guardrail: read instruction file: %w", err)
	}
	res := &scanned{skippedBinary: 1}
	if utf8.Valid(b) {
		if res, err = c.scanUnits(ctx, []*unit{{lines: []string{string(b)}}}, scanMode{}); err != nil {
			return err
		}
	}
	c.recordScan("", pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED, res)
	return nil
}
