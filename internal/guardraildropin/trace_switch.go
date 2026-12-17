package guardraildropin

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/footprintai/containarium/internal/guardrailhook"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// A box's agent task trace switch (#4383) is a root-owned file beside the
// pinned hook binary, not an argument in the managed drop-in. The drop-in is
// one set of bytes for every box, and a pinned hook binary older than --trace
// would reject the flag and, with onFailure "block", stop every tool call.
// A binary that does not know the file ignores it.

// traceSwitchScript runs as root in the box. $1 is the switch file; $2 "on"
// puts an empty regular file there, anything else removes it. A link or a
// directory at the path is replaced, never followed.
const traceSwitchScript = `p=$1
t=$1.new
if [ "$2" = on ]; then
  if [ -f "$p" ] && [ ! -L "$p" ]; then exit 0; fi
  rm -rf -- "$p" "$t" && : >"$t" && chmod 0644 "$t" && mv -T -- "$t" "$p"
else
  rm -rf -- "$p" "$t"
fi`

func (m *Manager) traceSwitch(container, mode string) error {
	out, code, err := m.checker.run.script(container, traceSwitchScript, guardrailhook.TraceSwitchPath, mode)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("trace switch %s in %q: exit %d: %s", mode, container, code, strconv.Quote(strings.TrimSpace(out)))
	}
	return nil
}

// syncTrace brings the switch file of a running box whose hook is on in line
// with the box's trace mode. A box that never had a trace mode is not
// touched. The caller holds the box's lock.
func (m *Manager) syncTrace(container string) error {
	cfg, _, err := m.inst.GetRawInstance(container)
	if err != nil {
		return err
	}
	switch incus.TraceModeSwitch(cfg[incus.TraceModeKey]) {
	case incus.TraceModeOneSession:
		return m.traceSwitch(container, "on")
	case incus.TraceModeRemoving:
		if err := m.traceSwitch(container, "off"); err != nil {
			return err
		}
		return m.inst.UnsetConfig(container, incus.TraceModeKey)
	}
	return nil
}

// SetTraceMode switches a box's agent task trace: oneSession on, otherwise
// off. On needs the guardrail hook switched on (ErrHookOff): with no hook
// nothing would be recorded. On a stopped box the file is
// written or removed when the box next runs.
func (m *Manager) SetTraceMode(username string, oneSession bool) (BoxCoverage, error) {
	b, err := m.find(username)
	if err != nil {
		return BoxCoverage{}, err
	}
	if b.GuardrailHook != incus.GuardrailHookOn {
		if oneSession {
			return BoxCoverage{}, ErrHookOff
		}
		return m.coverageOf(b), nil // the hook's removal took the trace with it
	}
	want := incus.TraceModeOneSession
	if !oneSession {
		if b.TraceMode == incus.TraceModeOff {
			return m.coverageOf(b), nil
		}
		want = incus.TraceModeRemoving
		m.tellTraceOff(b.Name)
	}
	if err := m.inst.SetConfig(b.Name, incus.TraceModeKey, string(want)); err != nil {
		return BoxCoverage{}, err
	}
	if b.State == stateRunning {
		unlock := m.lockBox(b.Name)
		err := m.syncTrace(b.Name)
		unlock()
		if err != nil {
			return BoxCoverage{}, err
		}
	}
	return m.Coverage(username)
}
