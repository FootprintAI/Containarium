package guardrailhook

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Whether the agent uses a replacement. It checks one against the shape of
// the tool's result and, when it does not fit, sends the original and says
// nothing. Two things guard against that:
//
//   - the fixed values the agent itself puts in a result are left as they are
//     (hideFixedValues), so a replacement fits;
//   - PostToolUse notes what a used replacement must show, and PostToolBatch
//     stops the turn when it is not there (callNote).

// hideFixedValues takes out of tree, a result of tool, the fields that hold
// one of a fixed set of words the agent chose, and returns how many there
// were and what puts them back:
//
//   - a Read: file.notText ("nul", "utf16be");
//   - a Bash call: kind and action of each entry of gitOperation ("committed",
//     "merged").
//
// Another value than such a word (fixedValue) stays, and is text like any
// other.
func hideFixedValues(tool string, tree any) (n int, restore func()) {
	root, _ := tree.(map[string]any)
	var undo []func()
	hide := func(holder map[string]any, key string) {
		if v, ok := holder[key].(string); ok && fixedValue(v) {
			delete(holder, key)
			undo = append(undo, func() { holder[key] = v })
		}
	}
	switch tool {
	case "Read":
		file, _ := root["file"].(map[string]any)
		hide(file, "notText")
	case bashTool:
		ops, _ := root["gitOperation"].(map[string]any)
		for _, op := range ops {
			entry, _ := op.(map[string]any)
			hide(entry, "kind")
			hide(entry, "action")
		}
	}
	return len(undo), func() {
		for _, f := range undo {
			f()
		}
	}
}

// fixedValue: a lowercase letter, then lowercase letters, digits, "_" and
// "-", at most maxTokenLen bytes.
func fixedValue(s string) bool {
	if s == "" || len(s) > maxTokenLen || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	return strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789_-") == ""
}

// notShown are the fields of a tool's result whose text the agent does not
// send, at the top or in "file". A notice there alone cannot be looked for in
// what is sent.
var notShown = map[string]map[string]bool{
	"Read":   {"filePath": true},
	bashTool: {"returnCodeInterpretation": true, "exitMeaning": true, "gitOperation": true},
}

// noticeExpected reports whether the notice of a result that was not scanned
// must be in what is sent: it replaced text the agent sends. Also when raw
// holds a NUL character and no replacement was asked for: the agent sends a
// space for it, so the scan at the batch may miss a value the NUL splits.
func noticeExpected(k kept, raw []byte) bool {
	return k.shown || bytes.Contains(raw, []byte(`\u0000`))
}

// markerExpected reports whether the marker of a value found in the result of
// tool must be in what is sent: the agent sends all the text of a Read, and
// that of a command unless it saved the output to a file and sends the start
// of it. It is not known of other tools; after an Edit, say, the agent sends a
// message of its own.
func markerExpected(tool string, raw []byte) bool {
	switch tool {
	case "Read":
		return true
	case bashTool:
		return !bytes.Contains(raw, []byte(`"persistedOutputPath"`))
	}
	return false
}

// savedOutput reports whether sent is the start of a command's output with the
// name of the file the agent saved all of it to. With a raised output limit
// the agent does that after PostToolUse, whose input then does not say so
// (markerExpected).
func savedOutput(tool string, sent []byte) bool {
	var text string
	return tool == bashTool && json.Unmarshal(sent, &text) == nil && strings.HasPrefix(text, "<persisted-output>\nOutput too large")
}
