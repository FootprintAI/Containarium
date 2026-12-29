package guardraildropin

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRenderDropIn(t *testing.T) {
	raw, err := Render(10*time.Second, DefaultEngineAddr, false, false)
	if err != nil {
		t.Fatal(err)
	}
	var got settings
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("drop-in is not JSON: %v", err)
	}
	if got.Env["CLAUDE_CODE_DISABLE_FILE_MENTIONS"] != "1" {
		t.Errorf("env = %v, want CLAUDE_CODE_DISABLE_FILE_MENTIONS=1", got.Env)
	}
	want := []string{"SessionStart", "PreToolUse", "PostToolUse", "PostToolUseFailure", "PostToolBatch", "UserPromptSubmit", "InstructionsLoaded"}
	if len(got.Hooks) != len(want) {
		t.Fatalf("hook events = %d, want %d", len(got.Hooks), len(want))
	}
	for _, ev := range want {
		groups := got.Hooks[ev]
		if len(groups) != 1 || len(groups[0].Hooks) != 1 {
			t.Fatalf("%s: want one hook, got %+v", ev, groups)
		}
		h := groups[0].Hooks[0]
		// Exec form: the binary and its args, no shell in between, so the
		// hook's parent is the client process (the stamp is keyed on it).
		if h.Type != "command" || h.Command != HookBinaryPath {
			t.Errorf("%s: command = %q (%s), want %q", ev, h.Command, h.Type, HookBinaryPath)
		}
		// The engine address is passed explicitly: without --engine the hook
		// has no engine and denies every call (#3952).
		if strings.Join(h.Args, " ") != "guardrail hook "+ev+" --engine unix:///run/containarium-engine/engine.sock" {
			t.Errorf("%s: args = %v", ev, h.Args)
		}
		if h.OnFailure != "block" || h.Timeout != 10 {
			t.Errorf("%s: onFailure=%q timeout=%d, want block/10", ev, h.OnFailure, h.Timeout)
		}
	}
	// A drop-in must leave any other managed policy alone.
	for _, banned := range []string{"allowManagedHooksOnly", "forceLoginMethod", "forceLoginOrgUUID", "disableAllHooks", "sh -c"} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("drop-in must not contain %q", banned)
		}
	}
}

func TestRenderRejectsSubSecondTimeout(t *testing.T) {
	if _, err := Render(500*time.Millisecond, DefaultEngineAddr, false, false); err == nil {
		t.Fatal("want an error for a timeout under one second")
	}
}

// With no engine address the drop-in passes no --engine; the hook then has
// no engine and fails closed (#3952).
func TestRenderWithoutEngineAddress(t *testing.T) {
	raw, err := Render(10*time.Second, "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "--engine") {
		t.Fatalf("drop-in names an engine:\n%s", raw)
	}
}

func TestOptionsDefaults(t *testing.T) {
	// The default is no engine (#3952); naming a unit means the operator's
	// engine on the packaged socket.
	o := Options{}.withDefaults()
	if o.EngineUnit != "" || o.EngineAddr != "" {
		t.Errorf("engine defaults = %q, %q", o.EngineUnit, o.EngineAddr)
	}
	o = operatorEngine.withDefaults()
	if o.EngineUnit != operatorUnit || o.EngineAddr != "unix:///run/containarium-engine/engine.sock" {
		t.Errorf("operator engine defaults = %q, %q", o.EngineUnit, o.EngineAddr)
	}
	// Above the engine's own 10 s scan deadline, so the engine (or the
	// hook's shorter deadline) answers before the client kills the hook.
	if o.HookTimeout != 15*time.Second {
		t.Errorf("hook timeout default = %s", o.HookTimeout)
	}
	o = Options{EngineUnit: EngineNone, EngineAddr: EngineNone}.withDefaults()
	if o.EngineUnit != "" || o.EngineAddr != "" {
		t.Errorf("none should clear both, got %q, %q", o.EngineUnit, o.EngineAddr)
	}
	for _, bad := range []string{"unix://relative.sock", "example.com:9091", "nonsense"} {
		if _, err := newChecker(newFakeBox(), Options{EngineUnit: operatorUnit, EngineAddr: bad}.withDefaults(), bytesBinary(testBinary)); err == nil {
			t.Errorf("engine address %q accepted", bad)
		}
	}
	for _, ok := range []string{"/run/x/engine.sock", "127.0.0.1:9091", "localhost:9091"} {
		if _, err := newChecker(newFakeBox(), Options{EngineUnit: operatorUnit, EngineAddr: ok}.withDefaults(), bytesBinary(testBinary)); err != nil {
			t.Errorf("engine address %q refused: %v", ok, err)
		}
	}
}

// #3851: with the wrap option off, Render's bytes are what they were before
// the option existed. There is no golden file; these digests were taken from
// Render at the commit before the change, so a drift in any hook's command,
// args, timeout or onFailure shows here. PostToolUseFailure was registered
// later, so it is taken out first.
func TestRenderWrapOffIsByteIdenticalToBeforeTheOption(t *testing.T) {
	for _, tc := range []struct {
		engine, sha string
	}{
		{DefaultEngineAddr, "d31a107faf34fcc6f8295492f85334552ae71cb9f31cf3bfa049259db9977f69"},
		{"", "e24fb1460c66b92f70527f0961013fc0424b1fba460436e0e5876d4c02f8f01a"},
		{legacyEngineAddr, "76082cc6d305b47393552c4272c52e7b11d8ce785d047a93804709fab492e26b"},
	} {
		raw, err := Render(DefaultHookTimeout, tc.engine, false, false)
		if err != nil {
			t.Fatal(err)
		}
		var s settings
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		delete(s.Hooks, "PostToolUseFailure")
		if raw, err = json.MarshalIndent(s, "", "  "); err != nil {
			t.Fatal(err)
		}
		if got := sha256Hex(append(raw, '\n')); got != tc.sha {
			t.Errorf("engine %q: drop-in digest = %s, want %s\n%s", tc.engine, got, tc.sha, raw)
		}
	}
}

// #3851: with the wrap option on, only PreToolUse gains an arg, as its own
// element after the engine flag, and nothing else in the file changes.
func TestRenderWrapOnChangesOnlyPreToolUseArgs(t *testing.T) {
	for _, engine := range []string{DefaultEngineAddr, ""} {
		offRaw, err := Render(10*time.Second, engine, false, false)
		if err != nil {
			t.Fatal(err)
		}
		onRaw, err := Render(10*time.Second, engine, true, false)
		if err != nil {
			t.Fatal(err)
		}
		var off, on settings
		if err := json.Unmarshal(offRaw, &off); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(onRaw, &on); err != nil {
			t.Fatal(err)
		}
		if len(on.Hooks) != len(off.Hooks) {
			t.Fatalf("event count %d, want %d", len(on.Hooks), len(off.Hooks))
		}
		for ev, groups := range off.Hooks {
			h := on.Hooks[ev][0].Hooks[0]
			want := groups[0].Hooks[0]
			if ev == "PreToolUse" {
				want.Args = append(append([]string{}, want.Args...), "--wrap-failed-commands")
			}
			if !reflect.DeepEqual(h, want) {
				t.Errorf("engine %q, %s: hook = %+v, want %+v", engine, ev, h, want)
			}
			if h.Command != HookBinaryPath {
				t.Errorf("%s: command = %q, the flag must not go into it", ev, h.Command)
			}
		}
		if !reflect.DeepEqual(on.Env, off.Env) {
			t.Errorf("env changed: %v vs %v", on.Env, off.Env)
		}
	}
}

func TestOptionsWrapFailedCommandsReachesTheRenderedDropIn(t *testing.T) {
	for _, wrap := range []bool{false, true} {
		c, err := newChecker(newFakeBox(), Options{WrapFailedCommands: wrap}.withDefaults(), bytesBinary(testBinary))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(c.dropIn), `"--wrap-failed-commands"`); got != wrap {
			t.Errorf("WrapFailedCommands=%v: drop-in has the flag = %v\n%s", wrap, got, c.dropIn)
		}
	}
}

// With the option on, the drop-in turns the client's attachments off; nothing
// else in the file changes, and with it off the variable is not named at all.
func TestRenderDisableAttachments(t *testing.T) {
	offRaw, err := Render(10*time.Second, DefaultEngineAddr, false, false)
	if err != nil {
		t.Fatal(err)
	}
	onRaw, err := Render(10*time.Second, DefaultEngineAddr, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(offRaw, []byte("CLAUDE_CODE_DISABLE_ATTACHMENTS")) {
		t.Errorf("option off, drop-in names the variable:\n%s", offRaw)
	}
	var off, on settings
	if err := json.Unmarshal(offRaw, &off); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(onRaw, &on); err != nil {
		t.Fatal(err)
	}
	if on.Env["CLAUDE_CODE_DISABLE_ATTACHMENTS"] != "1" || on.Env["CLAUDE_CODE_DISABLE_FILE_MENTIONS"] != "1" {
		t.Errorf("env = %v, want both variables set to 1", on.Env)
	}
	if !reflect.DeepEqual(on.Hooks, off.Hooks) {
		t.Errorf("hooks changed with the option: %v, want %v", on.Hooks, off.Hooks)
	}
}
