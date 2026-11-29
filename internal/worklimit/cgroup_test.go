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
