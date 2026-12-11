//go:build unix && !linux

package sandbox

import "runtime/debug"

// applyLimits bounds this process where RLIMIT_DATA is not enforced (macOS,
// for development): CPU time, the runtime's soft memory limit and goroutine
// stacks. The parent's deadline bounds the rest.
func applyLimits(l Limits) error {
	debug.SetMaxStack(l.Stack)
	debug.SetMemoryLimit(l.Memory)
	return setCPU(l)
}
