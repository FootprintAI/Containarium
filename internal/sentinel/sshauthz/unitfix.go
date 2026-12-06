package sshauthz

import (
	"errors"
	"regexp"
	"time"
)

// DefaultLoginGrace is the --login-grace-time the sshpiper unit templates
// render and the value EnsureLoginGraceInUnit writes into a stale unit.
const DefaultLoginGrace = 90 * time.Second

const defaultLoginGraceArg = "--login-grace-time 90s"

var (
	execStartSshpiperd = regexp.MustCompile(`(?m)^(ExecStart=\S*/sshpiperd)([ \t\\]|$)`)
	loginGraceFlag     = regexp.MustCompile(`--?login-grace-time(?:=|[ \t]+)(\S+)`)
)

// ErrNoSshpiperdExecStart is returned when the unit text has no ExecStart=
// line that starts sshpiperd.
var ErrNoSshpiperdExecStart = errors.New("unit has no ExecStart= line for sshpiperd")

// EnsureLoginGraceInUnit returns the sshpiper unit text with a
// --login-grace-time of at least MinLoginGrace, and whether it changed. A
// binary-only rollout leaves a sentinel on the old unit (#3125); this repairs
// that unit in place without re-rendering it, so operator-set flags survive.
//
// A missing flag is inserted straight after the sshpiperd binary (a global
// flag must precede the plugin chain). A value below MinLoginGrace, or one
// that is not a duration, is replaced. A unit that already satisfies the
// check is returned byte for byte.
func EnsureLoginGraceInUnit(unit string) (string, bool, error) {
	loc := execStartSshpiperd.FindStringSubmatchIndex(unit)
	if loc == nil {
		return unit, false, ErrNoSshpiperdExecStart
	}
	if m := loginGraceFlag.FindStringSubmatchIndex(unit); m != nil {
		d, err := time.ParseDuration(unit[m[2]:m[3]])
		if err == nil && d >= MinLoginGrace {
			return unit, false, nil
		}
		return unit[:m[0]] + defaultLoginGraceArg + unit[m[1]:], true, nil
	}
	end := loc[3] // end of the "ExecStart=<path>/sshpiperd" group
	return unit[:end] + " " + defaultLoginGraceArg + unit[end:], true, nil
}
