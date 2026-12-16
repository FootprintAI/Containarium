//go:build !linux

package server

import "errors"

// bootClockNS: the workspace watch runs on Linux only.
func bootClockNS() (int64, error) { return 0, errors.New("boot clock is read on Linux only") }

func userTickHZ() uint64 { return 100 }
