//go:build linux

package sandbox

import (
	"fmt"
	"runtime/debug"
	"syscall"
)

// applyLimits bounds this process: CPU time, memory (RLIMIT_DATA at the hard
// ceiling hardLimit, so a runaway allocation fails in this process rather
// than taking the pod's memory, and the runtime's soft limit well below it),
// and goroutine stacks.
func applyLimits(l Limits) error {
	debug.SetMaxStack(l.Stack)
	debug.SetMemoryLimit(softLimit(l.Memory))
	if err := setCPU(l); err != nil {
		return err
	}
	data := uint64(hardLimit(l.Memory))
	if err := syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: data, Max: data}); err != nil {
		return fmt.Errorf("applyLimits: RLIMIT_DATA: %w", err)
	}
	return nil
}
