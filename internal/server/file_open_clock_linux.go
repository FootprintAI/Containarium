//go:build linux

package server

import "golang.org/x/sys/unix"

// bootClockNS reads CLOCK_BOOTTIME in nanoseconds, the clock the workspace
// open records are stamped with (#4377).
func bootClockNS() (int64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return ts.Nano(), nil
}

func userTickHZ() uint64 { return userHZ }
