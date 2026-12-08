//go:build !windows

package agentbox

import "github.com/mark3labs/mcp-go/mcp"

// MCP behavior hints for the in-box tools. mcp.NewTool defaults every tool to
// "destructive, not read-only, open world", so each tool states its own.
//
// They are hints a client uses to decide what to offer or auto-approve, not a
// security control: the box's filesystem permissions and AGENTBOX_ROOT are.

// worldScope says whether a tool reaches outside the box.
type worldScope bool

const (
	closedWorld worldScope = false
	openWorld   worldScope = true
)

func annotation(readOnly, destructive, idempotent bool, world worldScope) mcp.ToolOption {
	return mcp.WithToolAnnotation(mcp.ToolAnnotation{
		ReadOnlyHint:    mcp.ToBoolPtr(readOnly),
		DestructiveHint: mcp.ToBoolPtr(destructive),
		IdempotentHint:  mcp.ToBoolPtr(idempotent),
		OpenWorldHint:   mcp.ToBoolPtr(bool(world)),
	})
}

// readOnlyAnnotation is for a tool that changes nothing in the box.
func readOnlyAnnotation() mcp.ToolOption { return annotation(true, false, true, closedWorld) }

// additiveAnnotation is for a tool that writes but deletes and overwrites
// nothing.
func additiveAnnotation() mcp.ToolOption { return annotation(false, false, false, closedWorld) }

// destructiveAnnotation is for a tool that may delete, overwrite, stop a
// process or run arbitrary code.
func destructiveAnnotation(world worldScope) mcp.ToolOption {
	return annotation(false, true, false, world)
}
