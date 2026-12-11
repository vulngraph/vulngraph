package memlimit

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// referenceContainerMiB/referenceGoMemLimitMiB are an example large-worker
// sizing of worker.resources.limits.memory / worker.goMemLimit, the same one
// internal/app/graphstore's NodeBudget is derived from. The chart ships small
// defaults, so no values file holds this configuration; keep the two tests'
// copies in step by hand.
const (
	referenceContainerMiB  = 20480
	referenceGoMemLimitMiB = 8192
)

// TestDerive_ReferenceConfiguration asserts the two properties this package
// actually promises against that reference configuration: deriving must never
// RAISE the ceiling an explicit GOMEMLIMIT already set, and the derived budget
// (had no explicit override been set) must still fit inside the container.
func TestDerive_ReferenceConfiguration(t *testing.T) {
	container := int64(referenceContainerMiB) * MiB
	reserve := DefaultReserveMiB * MiB
	envLimit := int64(referenceGoMemLimitMiB) * MiB

	t.Run("the deployed explicit GOMEMLIMIT is tighter than derived, and wins", func(t *testing.T) {
		derived := container - reserve
		require.Lessf(t, envLimit, derived,
			"worker.goMemLimit %dMiB is no longer tighter than the derived budget %dMiB — if the container "+
				"limit was raised without raising goMemLimit to match, memlimit.Derive will silently start "+
				"applying the (looser) derived value instead of the explicit one an operator set",
			envLimit/MiB, derived/MiB)
		b := Derive(container, reserve, envLimit)
		require.True(t, b.Applied)
		require.Equal(t, envLimit, b.GoLimit,
			"deriving must never RAISE the ceiling an operator already set")
		require.Contains(t, b.Reason, "tighter")
	})

	t.Run("with no explicit limit the derived budget still fits the deployed container", func(t *testing.T) {
		b := Derive(container, reserve, 0)
		require.True(t, b.Applied)
		require.LessOrEqual(t, b.GoLimit+reserve, container)
	})
}

func TestDerive(t *testing.T) {
	tests := []struct {
		name                      string
		cgroup, reserve, envLimit int64
		wantApplied               bool
		wantLimit                 int64
		wantReason                string
	}{
		{
			name:        "no cgroup limit visible → leave the runtime alone",
			reserve:     1024 * MiB,
			wantApplied: false, wantReason: "no cgroup memory limit visible",
		},
		{
			name:   "an explicit limit LOOSER than derived is tightened to derived",
			cgroup: 8192 * MiB, reserve: 1024 * MiB, envLimit: 100000 * MiB,
			wantApplied: true, wantLimit: 7168 * MiB,
		},
		{
			name:   "derived budget subtracts the reserve",
			cgroup: 8192 * MiB, reserve: 1024 * MiB,
			wantApplied: true, wantLimit: 7168 * MiB,
		},
		{
			name:   "a larger reserve shrinks the Go budget",
			cgroup: 8192 * MiB, reserve: 4096 * MiB,
			wantApplied: true, wantLimit: 4096 * MiB,
		},
		{
			name:   "a derived budget under the floor is refused, not applied",
			cgroup: 1280 * MiB, reserve: 1024 * MiB,
			wantApplied: false, wantReason: "below the",
		},
		{
			name:   "an explicit limit tighter than derived is honoured",
			cgroup: 16384 * MiB, reserve: 1024 * MiB, envLimit: 8192 * MiB,
			wantApplied: true, wantLimit: 8192 * MiB, wantReason: "tighter",
		},
		{
			name:    "an explicit limit with no cgroup limit stands as-is, unapplied",
			reserve: 1024 * MiB, envLimit: 8192 * MiB,
			wantApplied: false, wantReason: "nothing to derive from",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := Derive(tc.cgroup, tc.reserve, tc.envLimit)
			require.Equal(t, tc.wantApplied, b.Applied)
			if tc.wantLimit != 0 {
				require.Equal(t, tc.wantLimit, b.GoLimit)
			}
			if tc.wantReason != "" {
				require.Contains(t, b.Reason, tc.wantReason)
			}
			require.NotEmpty(t, b.Reason, "every outcome must explain itself")
			if b.Applied && tc.cgroup > 0 {
				require.LessOrEqual(t, b.GoLimit+tc.reserve, tc.cgroup,
					"an applied budget must never oversubscribe the container")
			}
		})
	}
}

func TestDeriveWorker(t *testing.T) {
	tests := []struct {
		name       string
		cgroup     int64
		envLimit   int64
		wantLimit  int64
		wantReason string
	}{
		{name: "a large container is capped at its share",
			cgroup: 16384 * MiB, wantLimit: 12288 * MiB, wantReason: "admission threshold"},
		{name: "on a 4 GiB container the reserve is already as tight",
			cgroup: 4096 * MiB, wantLimit: 3072 * MiB, wantReason: "reserve"},
		{name: "a small container keeps the tighter reserve bound",
			cgroup: 3072 * MiB, wantLimit: 2048 * MiB, wantReason: "reserve"},
		{name: "an explicit limit tighter than the share is honoured",
			cgroup: 16384 * MiB, envLimit: 4096 * MiB, wantLimit: 4096 * MiB, wantReason: "tighter"},
		{name: "an explicit limit looser than the share is tightened to it",
			cgroup: 16384 * MiB, envLimit: 14000 * MiB, wantLimit: 12288 * MiB, wantReason: "admission threshold"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := DeriveWorker(tc.cgroup, 1024*MiB, tc.envLimit)
			require.True(t, b.Applied)
			require.Equal(t, tc.wantLimit, b.GoLimit)
			require.Contains(t, b.Reason, tc.wantReason)
			require.LessOrEqual(t, b.GoLimit, tc.cgroup*WorkerSharePercent/100,
				"Go must stay within the worker's share")
			require.LessOrEqual(t, b.GoLimit, Derive(tc.cgroup, 1024*MiB, tc.envLimit).GoLimit,
				"the worker cap only ever tightens")
		})
	}
	t.Run("the sandbox plan comes out of the share and the derived budget", func(t *testing.T) {
		b := DeriveWorkerWithSandbox(16384*MiB, 2048*MiB, 1024*MiB, 0)
		require.True(t, b.Applied)
		require.Equal(t, 10240*MiB, b.GoLimit, "75 percent of 16 GiB minus the 2 GiB sandbox")
		require.Equal(t, 2048*MiB, b.SandboxReserve)
		b = DeriveWorkerWithSandbox(4096*MiB, 820*MiB, 1024*MiB, 0)
		require.Equal(t, 2252*MiB, b.GoLimit, "4 GiB minus the sandbox and the reserve")
		require.Contains(t, b.Reason, "sandbox")
		require.LessOrEqual(t, b.GoLimit+b.SandboxReserve+b.Reserve, int64(4096*MiB))
	})
	t.Run("a share under the floor is refused, not applied", func(t *testing.T) {
		b := DeriveWorker(640*MiB, 256*MiB, 0)
		require.False(t, b.Applied)
		require.Contains(t, b.Reason, "below the")
	})
}

// The sandbox reserve is held back from the worker's Go budget on both bounds,
// and the ceiling is what leaves the budget at its floor.
func TestDeriveWorkerWithSandbox(t *testing.T) {
	for _, tc := range []struct{ cgroup, reserve int64 }{
		{16384 * MiB, 1024 * MiB}, // the share binds
		{4096 * MiB, 1536 * MiB},  // the reserve binds
	} {
		plain := DeriveWorker(tc.cgroup, tc.reserve, 0)
		b := DeriveWorkerWithSandbox(tc.cgroup, 512*MiB, tc.reserve, 0)
		require.True(t, b.Applied)
		require.Equal(t, plain.GoLimit-512*MiB, b.GoLimit)
		require.Equal(t, 512*MiB, b.SandboxReserve)

		ceiling := WorkerSandboxCeiling(tc.cgroup, tc.reserve, 0)
		atCeiling := DeriveWorkerWithSandbox(tc.cgroup, ceiling, tc.reserve, 0)
		require.True(t, atCeiling.Applied)
		require.Equal(t, MinGoLimitMiB*MiB, atCeiling.GoLimit)
		require.False(t, DeriveWorkerWithSandbox(tc.cgroup, ceiling+MiB, tc.reserve, 0).Applied)
	}
	require.Zero(t, WorkerSandboxCeiling(0, 1024*MiB, 0), "no container limit, nothing to derive from")
	require.Zero(t, WorkerSandboxCeiling(1280*MiB, 768*MiB, 0), "no room above the floor")
}

// Derive must never hand the runtime a non-positive limit, which would be an
// immediate GC death spiral.
func TestDerive_NeverAppliesNonPositive(t *testing.T) {
	for _, reserve := range []int64{4096, 8192, 16384, 32768} {
		b := Derive(4096*MiB, reserve*MiB, 0)
		if b.Applied {
			require.Greater(t, b.GoLimit, int64(0))
		}
	}
}

func TestParseGoMemLimit(t *testing.T) {
	tests := map[string]int64{
		"":           0,
		"off":        0,
		"12800MiB":   12800 * MiB,
		" 12800MiB ": 12800 * MiB,
		"4GiB":       4 << 30,
		"1TiB":       1 << 40,
		"1024KiB":    1 << 20,
		"1048576B":   1 << 20,
		"1048576":    1 << 20, // bare byte count, as the runtime accepts
		"garbage":    0,
		"-5MiB":      0,
		"0":          0,
		"12800 MiB":  12800 * MiB,
	}
	for in, want := range tests {
		t.Run(in, func(t *testing.T) {
			require.Equal(t, want, parseGoMemLimit(in))
		})
	}
}

func TestReserveFromEnv(t *testing.T) {
	require.Equal(t, DefaultReserveMiB*MiB, reserveFromEnv(func(string) string { return "" }))
	require.Equal(t, int64(2048)*MiB, reserveFromEnv(func(string) string { return "2048" }))
	require.Equal(t, DefaultReserveMiB*MiB, reserveFromEnv(func(string) string { return "nonsense" }),
		"a malformed override falls back to the default rather than to zero")
	require.Equal(t, DefaultReserveMiB*MiB, reserveFromEnv(func(string) string { return "-1" }))
}

func TestBudgetString(t *testing.T) {
	b := Derive(16384*MiB, 1024*MiB, 0)
	require.Contains(t, b.String(), "cgroup=16384MiB")
	require.Contains(t, b.String(), "go_limit=15360MiB")
	require.Contains(t, b.String(), "sandbox_reserve=0MiB")
	require.Contains(t, b.String(), "gogc=")
	require.Contains(t, b.String(), "applied=true")
}
