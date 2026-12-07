//go:build linux

package waf

import "golang.org/x/sys/unix"

// MonotonicNanos is CLOCK_MONOTONIC, the clock bpf_ktime_get_ns reads. It
// returns 0, which reads as "stopped", if the clock cannot be read.
func MonotonicNanos() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano()) // #nosec G115 -- the monotonic clock is not negative
}
