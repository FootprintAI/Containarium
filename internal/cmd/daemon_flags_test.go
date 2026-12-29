//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/footprintai/containarium/internal/guardraildropin"
)

// #2735 (slice D of #2263): the compatibility release has shipped. The
// removed bridge DNS flags must now fail parsing rather than remain no-ops.
func TestBridgeDNSFlagsRemoved(t *testing.T) {
	for _, tc := range []struct {
		name string
		arg  string
	}{
		{"bridge-dns-reconcile", "--bridge-dns-reconcile=false"},
		{"bridge-dns-create", "--bridge-dns-create"},
		{"dns-passthrough-host", "--dns-passthrough-host=api.example.com"},
		{"dns-passthrough-host", "--dns-passthrough-host="},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			if daemonCmd.Flags().Lookup(tc.name) != nil {
				t.Errorf("removed flag --%s is still registered", tc.name)
			}

			fs := pflag.NewFlagSet("daemon", pflag.ContinueOnError)
			fs.SetOutput(io.Discard)
			fs.AddFlagSet(daemonCmd.Flags())
			err := fs.Parse([]string{tc.arg})
			if err == nil || !strings.Contains(err.Error(), "unknown flag: --"+tc.name) {
				t.Errorf("parse %q: got %v, want unknown flag: --%s", tc.arg, err, tc.name)
			}
		})
	}
}

// #3128: --pool-headroom-floor is repeatable, one <pool>=<percent> per
// occurrence, and a bad value fails at parse time rather than at the first
// refused create.
func TestPoolHeadroomFloorFlag(t *testing.T) {
	f := daemonCmd.Flags().Lookup("pool-headroom-floor")
	if f == nil {
		t.Fatal("flag --pool-headroom-floor is not registered")
	}
	reset := func() {
		for k := range poolHeadroomFloors {
			delete(poolHeadroomFloors, k)
		}
		f.Changed = false
	}
	t.Cleanup(reset)

	reset()
	fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
	fs.AddFlag(f)
	if err := fs.Parse([]string{"--pool-headroom-floor=fast=90", "--pool-headroom-floor", "tank=98"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if want := (map[string]int{"fast": 90, "tank": 98}); !reflect.DeepEqual(map[string]int(poolHeadroomFloors), want) {
		t.Errorf("floors = %v, want %v", poolHeadroomFloors, want)
	}

	for _, bad := range []string{"fast", "fast=85", "fast=100"} {
		reset()
		fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
		fs.AddFlag(f)
		if err := fs.Parse([]string{"--pool-headroom-floor=" + bad}); err == nil {
			t.Errorf("--pool-headroom-floor=%s parsed without error", bad)
		}
	}
}

// #3851: --guardrail-hook-wrap-failed-commands is off by default and fills
// the Options field that the drop-in renderer reads (the daemon hands
// daemonGuardrailHook to the server whole, which hands it to the manager).
func TestGuardrailHookWrapFailedCommandsFlag(t *testing.T) {
	f := daemonCmd.Flags().Lookup("guardrail-hook-wrap-failed-commands")
	if f == nil {
		t.Fatal("flag --guardrail-hook-wrap-failed-commands is not registered")
	}
	if f.DefValue != "false" || daemonGuardrailHook.WrapFailedCommands {
		t.Fatalf("default = %q, field = %v; the wrapper must be off by default", f.DefValue, daemonGuardrailHook.WrapFailedCommands)
	}
	t.Cleanup(func() { daemonGuardrailHook.WrapFailedCommands = false })
	fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
	fs.AddFlag(f)
	if err := fs.Parse([]string{"--guardrail-hook-wrap-failed-commands"}); err != nil {
		t.Fatal(err)
	}
	if !daemonGuardrailHook.WrapFailedCommands {
		t.Fatal("the flag did not reach daemonGuardrailHook.WrapFailedCommands")
	}
}

// The shared-engine mode (#4065) is off by default and reaches the options.
func TestGuardrailHookEngineHostSocketFlag(t *testing.T) {
	f := daemonCmd.Flags().Lookup("guardrail-hook-engine-host-socket")
	if f == nil {
		t.Fatal("flag --guardrail-hook-engine-host-socket is not registered")
	}
	if f.DefValue != "" || daemonGuardrailHook.EngineHostSocket != "" {
		t.Fatalf("default = %q, field = %q; an engine in each box must stay the default", f.DefValue, daemonGuardrailHook.EngineHostSocket)
	}
	t.Cleanup(func() { daemonGuardrailHook.EngineHostSocket = "" })
	fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
	fs.AddFlag(f)
	if err := fs.Parse([]string{"--guardrail-hook-engine-host-socket=/run/containarium-engines/{tenant}.sock"}); err != nil {
		t.Fatal(err)
	}
	if got := daemonGuardrailHook.EngineHostSocket; got != "/run/containarium-engines/{tenant}.sock" {
		t.Fatalf("the flag did not reach the options: %q", got)
	}
}

// A bad combination of guardrail hook flags stops the daemon at start; it must
// not start with the hook manager silently disabled for every box (#4065).
func TestCheckGuardrailHookFlagsRefusesAConflict(t *testing.T) {
	saved := daemonGuardrailHook
	t.Cleanup(func() { daemonGuardrailHook = saved })
	for name, set := range map[string]func(*guardraildropin.Options){
		"relative template": func(o *guardraildropin.Options) { o.EngineHostSocket = "relative/{tenant}.sock" },
		"with a unit": func(o *guardraildropin.Options) {
			o.EngineHostSocket = "/run/e/{tenant}.sock"
			o.EngineUnit = "x.service"
		},
		"with an address": func(o *guardraildropin.Options) {
			o.EngineHostSocket = "/run/e/{tenant}.sock"
			o.EngineAddr = "127.0.0.1:9"
		},
	} {
		daemonGuardrailHook = guardraildropin.Options{}
		set(&daemonGuardrailHook)
		if err := checkGuardrailHookFlags(); err == nil {
			t.Errorf("%s: the daemon would start", name)
		}
	}
	daemonGuardrailHook = guardraildropin.Options{EngineHostSocket: "/run/e/{tenant}.sock"}
	if err := checkGuardrailHookFlags(); err != nil {
		t.Errorf("a valid shared-engine setting was refused: %v", err)
	}
	daemonGuardrailHook = guardraildropin.Options{}
	if err := checkGuardrailHookFlags(); err != nil {
		t.Errorf("the default was refused: %v", err)
	}
}

// --guardrail-hook-disable-attachments is on by default, so the drop-in the
// daemon renders turns the client's attachments off; =false turns that off.
func TestGuardrailHookDisableAttachmentsFlag(t *testing.T) {
	f := daemonCmd.Flags().Lookup("guardrail-hook-disable-attachments")
	if f == nil {
		t.Fatal("flag --guardrail-hook-disable-attachments is not registered")
	}
	if f.DefValue != "true" || !daemonGuardrailHook.DisableAttachments {
		t.Fatalf("default = %q, field = %v; the option must be on by default", f.DefValue, daemonGuardrailHook.DisableAttachments)
	}
	t.Cleanup(func() { daemonGuardrailHook.DisableAttachments = true })
	for _, tc := range []struct {
		arg  string
		want bool
	}{
		{"--guardrail-hook-disable-attachments=false", false},
		{"--guardrail-hook-disable-attachments", true},
	} {
		fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
		fs.AddFlag(f)
		if err := fs.Parse([]string{tc.arg}); err != nil {
			t.Fatal(err)
		}
		dropIn, err := guardraildropin.Render(guardraildropin.DefaultHookTimeout, "", false, daemonGuardrailHook.DisableAttachments)
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.Contains(dropIn, []byte(`"CLAUDE_CODE_DISABLE_ATTACHMENTS": "1"`)); got != tc.want {
			t.Errorf("%s: drop-in sets the variable = %v, want %v\n%s", tc.arg, got, tc.want, dropIn)
		}
	}
}
