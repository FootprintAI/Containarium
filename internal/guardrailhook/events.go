package guardrailhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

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

// commandWrapper is put in front of a Bash command (#3765). What a failed
// command produces depends on the agent and its settings; output that did
// not go through PostToolUse went to the model unredacted. The EXIT trap runs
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
	"A body followed by a comment that holds a marker, such as return 0; /* [[TYPE:0123456789ab]] */, is a stand-in: the real code was withheld and the value it returns is not real, so do not write tests or conclusions that rely on it. " +
	"Markers cannot be used as the text an edit replaces (old_string): quote surrounding text that has no marker instead. " +
	"Markers are not turned back into values in shell commands, URLs, search queries or any other tool input. " +
	"WebFetch is refused while the guardrail is active; fetch a page with a shell command instead. " +
	"A shell command that exits with a non-zero status may end with a line [exit status N], added by the guardrail: the command exited with that status even though the tool call reports success. For most commands that is a failure; grep with no match and diff with differences also exit 1."

func (c *call) sessionStart() (*hookOutput, error) {
	if c.in.Source == "clear" {
		c.state.unblockSession(c.in.SessionID)
	}
	c.state.sweepCallNotes()
	return &hookOutput{HookSpecificOutput: &hookSpecific{HookEventName: c.eventName(), AdditionalContext: sessionContext}}, nil
}

// deny refuses a tool call and records why. It also leaves a note for
// PostToolBatch, which is handed the refusal as if it were the call's
// result: the tool did not run, so there is nothing of it to scan or stop.
func (c *call) deny(reason, detail string) (*hookOutput, error) {
	c.state.noteCall(c.in.SessionID, c.in.ToolUseID, callNote{Denied: true})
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

// toolInputStrings returns every string value in a tool input, at any depth:
// the command of a shell call and the path arguments of a file tool. An input
// that is not JSON has none.
func toolInputStrings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var tree any
	if json.Unmarshal(raw, &tree) != nil {
		return nil
	}
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			out = append(out, t)
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(tree)
	return out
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
	// A note left under this id by an earlier call is not this call's. A
	// denial below writes a new one.
	c.state.clearCallNote(c.in.SessionID, c.in.ToolUseID)
	// A held session still has, in the agent's memory, a result that was
	// stopped at PostToolBatch, so no call runs.
	if c.state.sessionBlocked(c.in.SessionID) {
		c.state.touchHold(c.in.SessionID)
		return c.deny("a tool result that was not checked or not redacted is held in this session, so no further call is run. "+heldAdvice, "session held")
	}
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
	if reason, detail := c.designatedWriteDenial(ctx, tool, fields); reason != "" {
		return c.deny(reason, detail)
	}
	if tool == "Read" {
		if reason, detail := c.oversizedReadDenial(fields); reason != "" {
			return c.deny(reason, detail)
		}
	}
	if tool == "Glob" {
		root, _ := stringField(fields, "path")
		pattern, _ := stringField(fields, "pattern")
		if c.globReachesStateDir(root, pattern) {
			return c.deny("this pattern can match files in the guardrail's own state directory, which is not readable from a session. Search a narrower directory.", "state directory reachable by Glob")
		}
	}
	for _, name := range spec.content {
		s, _ := stringField(fields, name)
		if problem, detail := c.sessionMarkerProblem(s); problem != "" {
			return c.deny(fmt.Sprintf("this edit contains %s. Nothing was written. %s", problem, denyAdvice["edit"]), detail+" in "+name)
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
	// The tool has already run and its result goes to the model unless
	// something stops it. Failing the hook would not, and neither does a
	// PostToolUse block. PostToolUse asks for a replacement; PostToolBatch
	// confirms what is sent and is the guarantee.
	//
	// When the engine cannot scan the result (not configured, failed, timed
	// out, or the mock) there is no weaker pass. A replacement is requested
	// for the tools in the allowlist (withholdValue), and the row says
	// NOT_SCANNED_PENDING: what was asked for, not the outcome.
	// PostToolBatch sees what is about to be sent and decides: withheld, or
	// the turn is stopped.
	path := resultPath(c.in.ToolName, c.in.ToolInput)
	redacted, res, err := c.scanValue(ctx, c.in.ToolName, c.in.ToolResponse,
		scanMode{rewrite: true, notice: c.withheldNotice(c.in.ToolUseID), path: path,
			input: toolInputStrings(c.in.ToolInput)})
	if err != nil {
		return nil, err
	}
	// The note tells PostToolBatch whether this result was scanned here.
	// Without it the batch takes the result as not scanned.
	// The flag of PostToolUseFailure stays in it.
	failure, _ := c.state.callNoteFor(c.in.SessionID, c.in.ToolUseID)
	note := callNote{Scanned: res.notScanned == "", NotScanned: res.notScanned, NoticeExpected: res.noticeExpected,
		FailedHidden: failure.FailedHidden,
		Zeroed:       redacted != nil && res.zeroed,
		HiddenValue:  res.hiddenValue && markerExpected(c.in.ToolName, c.in.ToolResponse)}
	note.Markers, note.Quoted = addedMarkers(c.in.ToolResponse, redacted)
	c.state.noteCall(c.in.SessionID, c.in.ToolUseID, note)
	c.recordScan(c.in.ToolName, c.in.ToolUseID, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_PENDING, res)
	if redacted == nil && res.userMessage == "" {
		return nil, nil
	}
	return &hookOutput{HookSpecificOutput: &hookSpecific{HookEventName: c.eventName(), UpdatedToolOutput: redacted, AdditionalContext: res.userMessage}}, nil
}

// postToolUseFailure looks at the text of a failed call. PostToolUse runs for
// that call only where the agent has the hooks from its managed settings, and
// gets the text after a prefix of the agent's own. Nothing this event answers
// changes or stops that text; the agent sends it with a space for each NUL
// character. PostToolBatch can read it in that form, but not without the NULs.
// So a text that holds one is scanned here without them, and a flag in the
// call's note tells PostToolBatch to stop the turn.
func (c *call) postToolUseFailure(ctx context.Context) error {
	if err := c.requireTool(); err != nil {
		return err
	}
	var text string
	if json.Unmarshal(c.in.Error, &text) != nil || !strings.Contains(text, "\x00") {
		return nil
	}
	bare, err := marshalJSON(strings.ReplaceAll(text, "\x00", ""))
	if err != nil {
		return err
	}
	_, res, err := c.scanValue(ctx, c.in.ToolName, bare,
		scanMode{anySize: true, path: resultPath(c.in.ToolName, c.in.ToolInput), input: toolInputStrings(c.in.ToolInput)})
	if err != nil {
		return err
	}
	if len(res.hits) > 0 || res.notScanned != "" {
		// In place of a note PostToolUse may have left: this one stops the
		// turn whatever that one says.
		c.state.noteCall(c.in.SessionID, c.in.ToolUseID, callNote{FailedHidden: true})
	}
	return nil
}

// addedMarkers lists the markers replacement holds more often than original
// does, and how often original holds those it has.
func addedMarkers(original, replacement []byte) (added []string, quoted map[string]int) {
	seen := map[string]bool{}
	for _, m := range markerRE.FindAll(replacement, -1) {
		s := string(m)
		if seen[s] {
			continue
		}
		seen[s] = true
		before := bytes.Count(original, m)
		if bytes.Count(replacement, m) <= before {
			continue
		}
		added = append(added, s)
		if before > 0 {
			if quoted == nil {
				quoted = map[string]int{}
			}
			quoted[s] = before
		}
	}
	return added, quoted
}

// replacementRejected reports that a replacement was asked for and what is
// about to be sent shows none of it: no added marker more often than the
// result already held it. found says the engine found a value in what is
// sent, which is the only sign left when the replacement only zeroed a
// number.
func replacementRejected(note callNote, sent []byte, found bool) bool {
	for _, m := range note.Markers {
		if bytes.Count(sent, []byte(m)) > note.Quoted[m] {
			return false
		}
	}
	return len(note.Markers) > 0 || note.Zeroed && found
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

// postToolBatch is the guarantee for tool results: the last hook before a
// batch of them is sent to the model, the only one that sees what will
// actually be sent (toolCall), and the only one that can stop it. A block
// here ends the turn before the request is made, in the main thread and in
// a subagent, wherever the hook is configured.
//
// Every call's content is scanned, whatever PostToolUse did or did not do:
// PostToolUse asks for a replacement; PostToolBatch confirms what is sent.
// PostToolUse does not run for every result. The turn is stopped for:
//
//   - content the engine cannot scan, with one exception: content that is
//     this call's notice (withheldNotice), alone or with other text the
//     engine scans clean, is the handler's own replacement and goes out;
//   - a finding in the content of a call PostToolUse did not scan: it could
//     not, it did not run, or it left no note for the call that can be
//     read. This scan is then the first one the result got, nothing
//     redacted it, and this event cannot.
//   - a finding in a result whose replacement the agent did not use: the
//     markers PostToolUse added are all missing from what is to be sent.
//     Without a finding too, when PostToolUse noted that the engine would
//     find none there (callNote.HiddenValue);
//   - a finding in the output of a failed command when PostToolUse replaced
//     nothing in it: the text it gets for one is not quite the text that is
//     sent, so its scan does not count for this one;
//   - a failed call when PostToolUseFailure noted that its text, with the NUL
//     characters it had, holds a value or could not be scanned
//     (callNote.FailedHidden), whatever the scan here says;
//   - a result PostToolUse could not scan, when the notice that was to
//     replace it is not in what is to be sent, whatever the scan here says.
//
// Any other finding is recorded (UNREDACTED_AT_BATCH) and stops the turn
// only with BlockOnBatchFinding.
//
// When the turn is stopped nothing in the batch is sent, so no row may say
// a call's replacement was: rows are written once the outcome of the whole
// batch is known.
func (c *call) postToolBatch(ctx context.Context) (*hookOutput, error) {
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
	// handler.go). A call reached after it is spent is not scanned, and is
	// treated like any other the engine could not scan.
	ctx, cancel := context.WithTimeout(ctx, c.h.cfg.BatchBudget)
	defer cancel()
	const source = pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT
	var found []hit
	// stopped are the rows of the calls the turn is stopped for; sent are
	// the rows of calls whose replacement goes out if nothing in the batch
	// stops the turn. Neither is written until that is known.
	var stopped, sent []*pb.GuardrailHookRecord
	// findings are the UNREDACTED_AT_BATCH rows, written with the others:
	// one that says the turn was stopped is written only once it was.
	var findings []batchFinding
	stop := false
	for _, tc := range c.in.ToolCalls {
		if len(tc.ToolResponse) == 0 {
			continue
		}
		note, noted := c.state.callNoteFor(c.in.SessionID, tc.ToolUseID)
		if note.Denied {
			// The tool did not run: this is the agent's wording of the
			// handler's own refusal, already recorded as DENIED.
			continue
		}
		path := resultPath(tc.ToolName, tc.ToolInput)
		_, res, err := c.scanValue(ctx, tc.ToolName, tc.ToolResponse, scanMode{anySize: true, path: path, input: toolInputStrings(tc.ToolInput)})
		if err != nil {
			// An earlier call of the batch already stops the turn: the
			// error stops it too (exit 2), and the result is still in the
			// agent's memory, so the session is held first. What earlier
			// calls of the batch found is still recorded.
			if stop {
				if herr := c.state.blockSession(c.in.SessionID); herr != nil {
					c.recordFindings(findings, batchNotHeld)
					return nil, errors.Join(err, fmt.Errorf("guardrail: could not hold the session: %w", herr))
				}
				c.recordFindings(findings, batchUnfinishedHeld)
				return nil, err
			}
			c.recordFindings(findings, batchUnfinished)
			return nil, err
		}
		// Why the result itself was not scanned at PostToolUse.
		why := note.NotScanned
		if why == "" && !note.Scanned {
			why = "PostToolUse left no note that it scanned this call"
			if !noted {
				why = "PostToolUse left no note for this call"
			}
		}
		foundHere := why != "" && len(res.hits) > 0
		if why == "" && (len(res.hits) > 0 || note.HiddenValue && !savedOutput(tc.ToolName, tc.ToolResponse)) && replacementRejected(note, tc.ToolResponse, len(res.hits) > 0) {
			why = "the agent did not use the replacement PostToolUse returned"
			foundHere = true
		}
		var text string
		if why == "" && len(res.hits) > 0 && len(note.Markers) == 0 && json.Unmarshal(tc.ToolResponse, &text) == nil && failedOutput(text) {
			why = "the command failed, and PostToolUse found nothing in the text it got"
			foundHere = true
		}
		f := batchFinding{tool: tc.ToolName, id: tc.ToolUseID, res: res}
		if foundHere {
			stop = true
			f.why = why + ", so nothing redacted this result"
		}
		findings = append(findings, f)
		found = append(found, res.hits...)

		row := &pb.GuardrailHookRecord{ToolName: tc.ToolName, ToolUseId: tc.ToolUseID, Source: source,
			EngineId: res.engine.id, EngineVersion: res.engine.version}
		notice := c.withheldNotice(tc.ToolUseID)
		replaced := notice != "" && bytes.Contains(tc.ToolResponse, []byte(notice))
		if why == "" {
			why = "PostToolUse scanned this result"
		}
		switch {
		case foundHere && len(res.hits) == 0:
			row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
			row.Detail = why + "; it replaced a value the engine does not find in the form the agent sends"
			stopped = append(stopped, row)
		case foundHere:
			if replaced || note.NotScanned != "" {
				row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
				row.Detail = why + "; the engine found a value at the batch in what was about to be sent for this call"
				stopped = append(stopped, row)
			}
		case note.FailedHidden:
			row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
			row.Detail = "the call failed, and its text without its NUL characters held a value or could not be scanned"
			stopped = append(stopped, row)
			stop = true
		case note.NoticeExpected && !replaced:
			// Whatever the scan says: the text may have changed since
			// PostToolUse in a way that hides a value from the engine.
			row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
			row.Detail = why + "; the notice that was to replace the result is not in what was about to be sent for this call"
			stopped = append(stopped, row)
			stop = true
		case replaced && res.notScanned == "":
			row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_WITHHELD
			row.Detail = why + "; the replacement was confirmed at the batch, and what was sent in its place was scanned"
			sent = append(sent, row)
		case replaced && onlyNotice(tc.ToolResponse, notice):
			row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_WITHHELD
			row.Detail = why + "; the replacement was confirmed at the batch, and nothing but the notice was sent in its place"
			sent = append(sent, row)
		case replaced:
			// More than the notice is about to be sent, and the engine could
			// not scan it. It goes out only if what is left without the notice
			// is scanned clean now.
			rest, label, restErr := c.scanRemainder(ctx, tc, notice)
			if restErr != "" {
				row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
				row.Detail = why + "; the notice was about to be sent with other text that could not be scanned: " + restErr
				stopped = append(stopped, row)
				stop = true
				break
			}
			row.EngineId, row.EngineVersion = label.id, label.version
			if len(rest) > 0 {
				findings = append(findings, batchFinding{tool: tc.ToolName, id: tc.ToolUseID,
					res: &scanned{hits: rest, engine: label}, why: why + ", and the text sent with the notice holds a value"})
				found = append(found, rest...)
				row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
				row.Detail = why + "; the engine found a value at the batch in the text sent with the notice"
				stopped = append(stopped, row)
				stop = true
				break
			}
			row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_PARTLY_WITHHELD
			row.Detail = why + "; the replacement was confirmed at the batch; what was sent could not be scanned whole (" + res.notScanned +
				"), and the text sent with the notice (numbers and type tokens it kept, the agent's own framing) was scanned on its own and was clean"
			sent = append(sent, row)
		case res.notScanned != "":
			row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
			row.Detail = res.notScanned + "; what was about to be sent for this call is not the handler's replacement"
			stopped = append(stopped, row)
			stop = true
		}
	}
	if !stop && (len(found) == 0 || !c.h.cfg.BlockOnBatchFinding) {
		c.recordFindings(findings, batchGoesOn)
		for _, row := range sent {
			c.record(row)
		}
		c.settleBatchNotes()
		return nil, nil
	}
	// Stopping here ends the turn but does not take the result out of the
	// agent's memory: it would go out with the next prompt or the next call.
	// So the session is held first, and the rows that say the turn was
	// stopped are written only once it is. A replacement that would have
	// gone out did not either: nothing in the batch was sent.
	if err := c.state.blockSession(c.in.SessionID); err != nil {
		c.recordFindings(findings, batchNotHeld)
		return nil, fmt.Errorf("guardrail: could not hold the session: %w", err)
	}
	c.settleBatchNotes()
	if stop {
		c.recordFindings(findings, batchHeld)
	} else {
		c.recordFindings(findings, batchHeldByFlag)
	}
	why := "another result of this batch"
	if !stop {
		why = "a value found at the batch (--block-on-batch-finding)"
	}
	for _, row := range sent {
		row.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
		row.Detail += "; the turn was stopped for " + why + ", so nothing was sent"
		c.record(row)
	}
	for _, row := range stopped {
		c.record(row)
	}
	if !stop {
		return &hookOutput{Decision: decisionBlock, Reason: "Guardrail: a tool result containing " + hitTypes(found) +
			" was about to reach the model unredacted, so the turn was stopped. " + heldAdvice}, nil
	}
	return &hookOutput{Decision: decisionBlock, Reason: "Guardrail: a tool result that could not be checked or redacted was about to reach the model, so the turn was stopped. " + heldAdvice}, nil
}

// settleBatchNotes takes the markers out of the notes of the batch's calls: it
// is decided. The rest stays until the daily cleanup, because where the hook is
// installed twice on one state directory another PostToolBatch for the same
// calls may still have to read it.
func (c *call) settleBatchNotes() {
	for _, tc := range c.in.ToolCalls {
		if note, _ := c.state.callNoteFor(c.in.SessionID, tc.ToolUseID); len(note.Markers) > 0 {
			note.Markers, note.Quoted, note.Zeroed, note.HiddenValue = nil, nil, false, false
			c.state.noteCall(c.in.SessionID, tc.ToolUseID, note)
		}
	}
}

// batchFinding is what the engine found at PostToolBatch in one call. why
// is set when the finding itself stops the turn.
type batchFinding struct {
	tool, id string
	res      *scanned
	why      string
}

// batchEnd is how a batch ended, for its UNREDACTED_AT_BATCH rows.
type batchEnd int

const (
	// batchGoesOn: nothing stopped the turn.
	batchGoesOn batchEnd = iota
	// batchHeld: a result of the batch stopped the turn and the session is
	// held.
	batchHeld
	// batchHeldByFlag: only a value found at the batch stopped the turn,
	// because of BlockOnBatchFinding, and the session is held.
	batchHeldByFlag
	// batchNotHeld: the turn was to be stopped but the session could not be
	// held.
	batchNotHeld
	// batchUnfinished: the hook failed before the batch was decided.
	batchUnfinished
	// batchUnfinishedHeld: the hook failed after a result of the batch had
	// already stopped the turn, and the session is held.
	batchUnfinishedHeld
)

// recordFindings writes the UNREDACTED_AT_BATCH rows of a batch. Only a row
// written once the session is held says the turn was stopped.
func (c *call) recordFindings(findings []batchFinding, end batchEnd) {
	for _, f := range findings {
		switch {
		case f.why != "" && (end == batchHeld || end == batchHeldByFlag):
			f.res.hitDetail = f.why + ": the turn was stopped"
		case f.why != "" && end == batchNotHeld:
			f.res.hitDetail = f.why + "; the session could not be held"
		case f.why != "" && end == batchUnfinished:
			f.res.hitDetail = f.why + "; the hook failed before the batch was decided"
		case f.why != "" && end == batchUnfinishedHeld:
			f.res.hitDetail = f.why + "; the hook failed later in the batch and the session is held"
		case end == batchHeldByFlag:
			f.res.hitDetail = "the turn was stopped by --block-on-batch-finding"
		}
		c.recordScan(f.tool, f.id, pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_TOOL_RESULT, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH,
			pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNSPECIFIED, f.res)
	}
}

// scanRemainder scans what is about to be sent for a call with every copy of
// its notice taken out. It returns the findings and the engine that
// answered, or why that text could not be scanned.
func (c *call) scanRemainder(ctx context.Context, tc toolCall, notice string) ([]hit, engineLabel, string) {
	rest := bytes.ReplaceAll(tc.ToolResponse, []byte(notice), nil)
	path := resultPath(tc.ToolName, tc.ToolInput)
	// Only a remainder that is the notice, numbers, keys and type tokens
	// (what the hook's own replacement keeps) drops the need for the file the
	// call read. Anything else beside the notice came from the agent or
	// another hook, may be a fragment of that file, and keeps the need.
	structural := onlyNoticeAndNumbers(tc.ToolResponse, notice)
	_, res, err := c.scanValue(ctx, tc.ToolName, rest, scanMode{anySize: true, path: path, remainder: structural})
	switch {
	case err != nil:
		return nil, engineLabel{}, "the text could not be read"
	case res.notScanned != "":
		return nil, res.engine, res.notScanned
	}
	return res.hits, res.engine, ""
}

// onlyNotice reports whether content, which carries notice, carries nothing
// else that could be text of the result: every string in it is the notice
// (repeated, with white space around it), empty, or a type token, there is
// no number (unless numbers is true), and every object key is a field name
// (keyToken).
func onlyNotice(content []byte, notice string) bool { return onlyStructure(content, notice, false) }

// onlyNoticeAndNumbers is onlyNotice but allows numbers: the replacement of a
// withheld Read keeps its numeric fields (numLines, startLine, totalLines).
func onlyNoticeAndNumbers(content []byte, notice string) bool {
	return onlyStructure(content, notice, true)
}

func onlyStructure(content []byte, notice string, numbers bool) bool {
	tree, err := decodeTree(content)
	if err != nil {
		return false
	}
	var only func(v any, key string) bool
	only = func(v any, key string) bool {
		switch t := v.(type) {
		case string:
			return strings.TrimSpace(strings.ReplaceAll(t, notice, "")) == "" || structuralToken(key, t)
		case json.Number:
			return numbers
		case map[string]any:
			for k, e := range t {
				if !keyToken(k) || !only(e, k) {
					return false
				}
			}
		case []any:
			for _, e := range t {
				if !only(e, "") {
					return false
				}
			}
		}
		return true
	}
	return only(tree, "")
}

// keyToken reports whether an object key has the shape of a field name: an
// ASCII letter, then letters and "_", at most maxTokenLen bytes ("text",
// "type", "mimeType", "media_type"). Anything else could be text.
func keyToken(k string) bool {
	if k == "" || len(k) > maxTokenLen {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c != '_' || i == 0) {
			return false
		}
	}
	return true
}

const heldAdvice = "This session still holds that result: run /clear or start a new session to continue."

// rawPromptAdvice follows the block of a prompt the user typed. The hook
// cannot rewrite a prompt, so any finding blocks it, personal data included;
// the wrapper redacts personal data before the prompt reaches the agent.
const rawPromptAdvice = "A prompt typed to the agent is always blocked when it contains a finding, even personal data that `containarium guardrail chat` would replace with a marker. Remove it and send the prompt again, or send it through `containarium guardrail chat`, which redacts personal data first (secrets are still refused)."

func (c *call) userPromptSubmit(ctx context.Context) (*hookOutput, error) {
	block := func(reason string) *hookOutput {
		return &hookOutput{Decision: decisionBlock, Reason: "Guardrail: " + reason,
			HookSpecificOutput: &hookSpecific{HookEventName: c.eventName(), SuppressOriginalPrompt: true}}
	}
	// Whatever stopped the turn: the result is still in the agent's memory
	// and would go out with this prompt.
	if c.state.sessionBlocked(c.in.SessionID) {
		c.state.touchHold(c.in.SessionID)
		return block("a tool result that was not checked or not redacted is held in this session, so prompts are refused. " + heldAdvice), nil
	}
	source, what := pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT, "this prompt contains %s and was not sent. "+rawPromptAdvice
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
	c.recordScan("", "", source, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNSPECIFIED, res)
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
	// A string field of the request must be UTF-8.
	res, err := c.scanUnits(ctx, []*unit{{lines: []string{strings.ToValidUTF8(string(b), "\uFFFD")}}}, scanMode{})
	if err != nil {
		return err
	}
	c.recordScan("", "", pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_INSTRUCTIONS,
		pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_DELIVERED, res)
	return nil
}
