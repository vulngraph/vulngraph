package worklimit

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCgroupMeasurementsKeepUnknownDistinctFromUnlimited(t *testing.T) {
	for _, tc := range []struct {
		name         string
		files        map[string]string
		memory, used int64
		cpu          float64
		wantErr      bool
	}{
		{"v2", map[string]string{"memory.max": "4294967296", "memory.current": "1234", "cpu.max": "100000 100000", "cpu.stat": "usage_usec 2500000\n"}, 4 << 30, 1234, 1, false},
		{"fractional", map[string]string{"memory.max": "4096", "memory.current": "2048", "cpu.max": "25000 100000", "cpu.stat": "usage_usec 1000\n"}, 4096, 2048, .25, false},
		{"unlimited", map[string]string{"memory.max": "max", "memory.current": "1234"}, 0, 1234, 0, false},
		{"v1", map[string]string{"memory/memory.limit_in_bytes": "4294967296", "memory/memory.usage_in_bytes": "2345"}, 4 << 30, 2345, 0, false},
		{"v1 unlimited", map[string]string{"memory/memory.limit_in_bytes": "9223372036854771712", "memory/memory.usage_in_bytes": "2345"}, 0, 2345, 0, false},
		{"missing", map[string]string{}, 0, 0, 0, true},
		{"missing current", map[string]string{"memory.max": "4096"}, 0, 0, 0, true},
		{"malformed limit", map[string]string{"memory.max": "NaN", "memory.current": "1234"}, 0, 0, 0, true},
		{"negative usage", map[string]string{"memory.max": "4096", "memory.current": "-1"}, 0, 0, 0, true},
		{"v2 working set", map[string]string{"memory.max": "4096", "memory.current": "3500", "memory.stat": "anon 900\nfile 2600\nactive_file 100\ninactive_file 2500\n"}, 4096, 1000, 0, false},
		{"v1 working set", map[string]string{"memory/memory.limit_in_bytes": "4096", "memory/memory.usage_in_bytes": "3500", "memory/memory.stat": "cache 2600\ninactive_file 10\ntotal_inactive_file 2500\n"}, 4096, 1000, 0, false},
		{"inactive above usage floors at zero", map[string]string{"memory.max": "4096", "memory.current": "100", "memory.stat": "inactive_file 200\n"}, 4096, 0, 0, false},
		{"unreadable stat keeps raw usage", map[string]string{"memory.max": "4096", "memory.current": "3500"}, 4096, 3500, 0, false},
		{"stat without inactive_file keeps raw usage", map[string]string{"memory.max": "4096", "memory.current": "3500", "memory.stat": "anon 3500\n"}, 4096, 3500, 0, false},
		{"malformed inactive_file keeps raw usage", map[string]string{"memory.max": "4096", "memory.current": "3500", "memory.stat": "inactive_file -5\n"}, 4096, 3500, 0, false},
		{"v2 ignores v1 total_ key", map[string]string{"memory.max": "4096", "memory.current": "3500", "memory.stat": "total_inactive_file 2500\n"}, 4096, 3500, 0, false},
		{"invalid CPU", map[string]string{"memory.max": "4096", "memory.current": "1234", "cpu.max": "+Inf 1", "cpu.stat": "usage_usec 123"}, 4096, 1234, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Now()
			sample, err := readCgroup(func(path string) ([]byte, error) {
				value, ok := tc.files[path[len("/sys/fs/cgroup/"):]]
				if !ok {
					return nil, os.ErrNotExist
				}
				return []byte(value), nil
			}, at)
			if tc.wantErr {
				require.Error(t, err)
				require.False(t, sample.MemoryKnown)
				return
			}
			require.NoError(t, err)
			require.True(t, sample.MemoryKnown)
			require.Equal(t, at, sample.At)
			require.Equal(t, tc.memory, sample.MemoryLimit)
			require.Equal(t, tc.used, sample.MemoryUsed)
			require.Equal(t, tc.cpu, sample.CPUQuota)
			require.Equal(t, tc.cpu > 0, sample.CPUKnown)
		})
	}
}

// A container whose usage is mostly reclaimable file cache has headroom: the
// controller must not throttle on cache the kernel gives back under pressure.
func TestCacheHeavyContainerWithLowWorkingSetIsNotThrottled(t *testing.T) {
	files := map[string]string{
		"memory.max":     "4294967296",
		"memory.current": "3650722201", // 85% of the limit
		"memory.stat":    "anon 536870912\ninactive_file 3006477107\n",
	}
	c := New(func() (Sample, error) {
		return readCgroup(func(path string) ([]byte, error) {
			value, ok := files[path[len("/sys/fs/cgroup/"):]]
			if !ok {
				return nil, os.ErrNotExist
			}
			return []byte(value), nil
		}, time.Now())
	})
	c.Refresh()
	status := c.Status()
	require.NotEqual(t, "throttled", status.State, status.Reason)
	require.Equal(t, int64(3650722201-3006477107), status.MemoryUsedBytes)
}
