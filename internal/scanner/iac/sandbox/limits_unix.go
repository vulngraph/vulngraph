//go:build unix

package sandbox

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// setCPU sets RLIMIT_CPU. The kernel signals SIGXCPU at the soft limit, which
// the Go runtime ignores unless asked, so the child exits on it; the hard
// limit a second later is the kernel's SIGKILL where it sends one (Linux).
func setCPU(l Limits) error {
	sec := uint64(l.CPU.Seconds())
	if sec == 0 {
		sec = 1
	}
	xcpu := make(chan os.Signal, 1)
	signal.Notify(xcpu, syscall.SIGXCPU)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				os.Exit(3)
			}
		}()
		<-xcpu
		fmt.Fprintln(os.Stderr, "iac sandbox: CPU time limit exceeded")
		os.Exit(3)
	}()
	if err := syscall.Setrlimit(syscall.RLIMIT_CPU, &syscall.Rlimit{Cur: sec, Max: sec + 1}); err != nil {
		return fmt.Errorf("setCPU: %w", err)
	}
	return nil
}
