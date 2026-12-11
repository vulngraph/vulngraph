//go:build unix && !linux

package sandbox

import "runtime/debug"

// applyLimits bounds this process where RLIMIT_DATA is not enforced (macOS,
// for development): CPU time, the runtime's memory limit and goroutine
// stacks. GOMEMLIMIT is soft — the runtime collects harder near it but does
// not stop allocating — so on macOS memory is bounded only by the parent's
// deadline.
func applyLimits(l Limits) error {
	debug.SetMaxStack(l.Stack)
	debug.SetMemoryLimit(softLimit(l.Memory))
	return setCPU(l)
}
