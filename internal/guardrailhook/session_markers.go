package guardrailhook

import (
	"errors"
	"io/fs"

	"github.com/footprintai/containarium/internal/guardrail"
)

// Session-issued markers in file writes (#4186, design #4177). A wrapper
// redacts each prompt with `guardrail redact --session <session id>` into
// this state directory, so the model sees [EMAIL#1] for a value it never
// had and cannot put back. A file write holding that marker would write the
// placeholder, not the value, so PreToolUse refuses it. Only markers the
// current session issued are refused: the [TYPE#n] shape alone matches
// ordinary text such as [PR#12]. Shell commands and MCP tools are not
// checked, so this lowers the chance of a marker in a file and does not
// rule it out.

// sessionMarkerProblem returns a non-empty problem, naming no value, when
// content holds a marker issued in the current session, or, when the
// session's marker table cannot be read, a token shaped like one.
func (c *call) sessionMarkerProblem(content string) (problem, detail string) {
	tokens := guardrail.NumberedPlaceholders(content)
	if len(tokens) == 0 {
		return "", ""
	}
	if c.in.SessionID == "" {
		// A session marker is only ever issued under a session id.
		return "", ""
	}
	issued, err := guardrail.RedactSessionMarkers(c.state.dir, c.in.SessionID)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "" // no live state: this session issued nothing
	}
	if err != nil {
		return "text shaped like a marker (" + tokens[0] + "), and this session's marker table could not be read, so it cannot be told apart from a marker this session issued",
			"session marker table unreadable"
	}
	set := make(map[string]bool, len(issued))
	for _, m := range issued {
		set[m] = true
	}
	for _, tok := range tokens {
		if set[tok] {
			return "the marker " + tok + ", which stands in for personal data removed from this session's prompts; the value is not available to put back, so the file would get the marker instead",
				"session marker refused"
		}
	}
	return "", ""
}
