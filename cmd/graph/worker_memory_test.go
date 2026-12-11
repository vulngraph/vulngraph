package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/memlimit"
)

// The worker holds the sandbox back from its Go budget as its own reserve,
// and the sandbox only ever gets what leaves that budget at or above its
// floor: on the default chart, at 3Gi, and with a large configured sandbox
// alike, GOMEMLIMIT stays applied and everything fits the container.
func TestApplyWorkerMemoryKeepsGOMEMLIMIT(t *testing.T) {
	const mib = memlimit.MiB
	for name, tc := range map[string]struct {
		cgroup int64
		env    map[string]string
	}{
		"default chart, 4Gi": {4096 * mib, map[string]string{"LADYBUG_INTERNAL_PORT": "8090"}},
		"3Gi":                {3072 * mib, map[string]string{"LADYBUG_INTERNAL_PORT": "8090"}},
		"large sandbox":      {4096 * mib, map[string]string{"LADYBUG_INTERNAL_PORT": "8090", "IAC_SANDBOX_MEMORY_MIB": "4000"}},
		"no ladybug":         {4096 * mib, map[string]string{}},
	} {
		t.Run(name, func(t *testing.T) {
			getenv := func(k string) string { return tc.env[k] }
			var gotReserve int64
			apply := func(getenv func(string) string, ladybugMB int, sandboxReserve int64) memlimit.Budget {
				gotReserve = sandboxReserve
				return memlimit.DeriveWorkerWithSandbox(tc.cgroup, int64(ladybugMB)*mib, sandboxReserve, memlimit.DefaultReserveMiB*mib, 0)
			}
			plan, b := applyWorkerMemory(context.Background(), getenv, tc.cgroup, apply)
			require.Equal(t, plan.Total, gotReserve, "the sandbox is held back as its own reserve")
			require.Equal(t, plan.Total, b.SandboxReserve)
			require.True(t, b.Applied, "GOMEMLIMIT is never given up for the sandbox: %s", b.Reason)
			require.GreaterOrEqual(t, b.GoLimit, memlimit.MinGoLimitMiB*mib)
			require.LessOrEqual(t, b.GoLimit+b.LadybugBuffer+b.SandboxReserve, tc.cgroup)
		})
	}
}
