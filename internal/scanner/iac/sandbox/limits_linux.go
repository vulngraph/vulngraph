//go:build linux

package sandbox

import (
	"fmt"
	"runtime/debug"
	"syscall"
)

// applyLimits bounds this process: CPU time, memory (the runtime's soft limit,
// and RLIMIT_DATA above it so a runaway allocation fails rather than taking
// the pod's memory), and goroutine stacks.
func applyLimits(l Limits) error {
	debug.SetMaxStack(l.Stack)
	debug.SetMemoryLimit(l.Memory)
	if err := setCPU(l); err != nil {
		return err
	}
	data := uint64(l.Memory) + 512<<20 // headroom for the runtime above its soft limit
	if err := syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: data, Max: data}); err != nil {
		return fmt.Errorf("applyLimits: RLIMIT_DATA: %w", err)
	}
	return nil
}
