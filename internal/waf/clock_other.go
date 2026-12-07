//go:build !linux

package waf

import "time"

var processStart = time.Now()

// MonotonicNanos stands in off Linux, where no datapath reads it.
func MonotonicNanos() uint64 {
	return uint64(time.Since(processStart)) + 1 // #nosec G115 -- elapsed time is not negative
}
