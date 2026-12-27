package worklimit

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// NewContainer reads actual cgroup limits. Native development without cgroups is
// explicitly unmanaged; an unreadable Linux cgroup is unknown and defers work.
func NewContainer() *Controller {
	return New(func() (Sample, error) {
		if runtime.GOOS != "linux" {
			return Sample{At: time.Now(), MemoryKnown: true}, nil
		}
		return readCgroup(os.ReadFile, time.Now())
	})
}

func readCgroup(read func(string) ([]byte, error), now time.Time) (Sample, error) {
	s := Sample{At: now}
	base := "/sys/fs/cgroup/"
	limit, err := read(base + "memory.max")
	currentPath, statPath, inactiveKey := base+"memory.current", base+"memory.stat", "inactive_file"
	if os.IsNotExist(err) {
		limit, err = read(base + "memory/memory.limit_in_bytes")
		currentPath, statPath, inactiveKey = base+"memory/memory.usage_in_bytes", base+"memory/memory.stat", "total_inactive_file"
	}
	if err != nil {
		return s, fmt.Errorf("read worker memory limit: %w", err)
	}
	text := strings.TrimSpace(string(limit))
	if text != "max" {
		s.MemoryLimit, err = strconv.ParseInt(text, 10, 64)
		if err != nil || s.MemoryLimit <= 0 {
			return s, fmt.Errorf("invalid worker memory limit %q", text)
		}
		if s.MemoryLimit > 1<<50 {
			s.MemoryLimit = 0 // cgroup v1 unlimited sentinel
		}
	}
	current, err := read(currentPath)
	if err != nil {
		return s, fmt.Errorf("read worker memory usage: %w", err)
	}
	s.MemoryUsed, err = strconv.ParseInt(strings.TrimSpace(string(current)), 10, 64)
	if err != nil || s.MemoryUsed < 0 {
		return s, fmt.Errorf("invalid worker memory usage")
	}
	// The working set, as kubelet measures it: usage counts page cache from
	// clones, downloads and the sandbox that the kernel reclaims under
	// pressure, and a worker throttled on that cache never resumes. Without a
	// readable inactive_file the raw usage stands, an overstatement that only
	// defers work.
	if stat, statErr := read(statPath); statErr == nil {
		if inactive, ok := statValue(stat, inactiveKey); ok {
			s.MemoryUsed = max(0, s.MemoryUsed-inactive)
		}
	}
	s.MemoryKnown = true
	// Missing CPU telemetry does not erase a valid memory measurement. Admission
	// keeps conservative fixed concurrency; no fabricated utilization is reported.
	quota, qerr := read(base + "cpu.max")
	stats, serr := read(base + "cpu.stat")
	fields := strings.Fields(string(quota))
	if qerr == nil && serr == nil && len(fields) == 2 && fields[0] != "max" {
		q, e1 := strconv.ParseFloat(fields[0], 64)
		period, e2 := strconv.ParseFloat(fields[1], 64)
		if e1 == nil && e2 == nil && q > 0 && period > 0 && !math.IsInf(q/period, 0) && !math.IsNaN(q/period) {
			for _, line := range strings.Split(string(stats), "\n") {
				parts := strings.Fields(line)
				if len(parts) == 2 && parts[0] == "usage_usec" {
					usage, parseErr := strconv.ParseInt(parts[1], 10, 64)
					if parseErr == nil && usage >= 0 && usage <= int64(^uint64(0)>>1)/1000 {
						s.CPUQuota, s.CPUTime, s.CPUKnown = q/period, time.Duration(usage)*time.Microsecond, true
					}
				}
			}
		}
	}
	return s, nil
}

// statValue is one non-negative "key value" line of a cgroup memory.stat.
func statValue(stat []byte, key string) (int64, bool) {
	for _, line := range strings.Split(string(stat), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 2 && parts[0] == key {
			v, err := strconv.ParseInt(parts[1], 10, 64)
			return v, err == nil && v >= 0
		}
	}
	return 0, false
}
