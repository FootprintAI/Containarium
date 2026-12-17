- **A hook that did not fire is a trace coverage gap** (#4385). Hook rows now
  name the hook's own process, and the hook also records each `PostToolUse`.
  A start of the hook binary the kernel saw that left no row is a box gap
  (`HOOK_NO_ROW`), judged only for a client already seen leaving such rows
  with the same hook binary. A tool call with a `PostToolUse` row and no
  `PreToolUse` row is a box gap from its prompt (`PRE_TOOL_USE_MISSED`).
  Hand-run hooks, install checks, older pinned hooks, events that write no
  row, denied calls and rows already recorded as lost are not reported.
