package runtimeevent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDecode_SysdigSecureRuntimeEvent(t *testing.T) {
	ev := mustDecodeOne(t, "sysdig_runtime.json")
	require.Equal(t, Event{
		Source: SourceSysdig, Cluster: "prod",
		ObservedAt: time.Date(2026, 12, 8, 10, 20, 0, 123456789, time.UTC),
		Rule:       "Terminal shell in container", Severity: "error",
		Namespace: "shop", Pod: "web-5d8f7c9b6-x2k4q", Container: "web",
		Image: "registry.example.test/shop/web:1.4.2", Node: "worker-1",
		Binary: "/usr/bin/bash", Args: "bash -i", Message: ev.Message,
	}, ev)
	require.Contains(t, ev.Message, "A shell was spawned")
}

// Sysdig's severity is its own scale (High 0-3, Medium 4-5, Low 6, Info 7),
// not Falco's: High is stored as error, so it can never be promoted.
func TestDecode_SysdigSeverityAndTimestampUnits(t *testing.T) {
	for sev, want := range map[int]string{0: "error", 1: "error", 2: "error", 3: "error", 4: "warning", 5: "warning", 6: "notice", 7: "informational", 8: "", -1: ""} {
		body := fmt.Sprintf(`{"timestamp":1796725200000,"severity":%d,"content":{"ruleName":"r","fields":{}}}`, sev)
		b, err := decode(t, body)
		require.NoError(t, err)
		require.Equal(t, want, b.Events[0].Severity, "severity %d", sev)
	}
	for _, ts := range []string{"1796725200000", "1796725200000000", "1796725200000000000"} {
		b, err := decode(t, `{"timestamp":`+ts+`,"content":{"ruleName":"r"}}`)
		require.NoError(t, err)
		require.Equal(t, time.Date(2026, 12, 8, 10, 20, 0, 0, time.UTC), b.Events[0].ObservedAt, ts)
	}
	for _, bad := range []string{
		`{"content":{"ruleName":"r"}}`,
		`{"timestamp":"soon","content":{"ruleName":"r"}}`,
		`{"timestamp":-5,"content":{"ruleName":"r"}}`,
		`{"timestamp":1796725200000,"content":{"ruleName":""}}`,
	} {
		_, err := decode(t, bad)
		require.ErrorIs(t, err, ErrInvalid, bad)
	}
}

func TestDecode_GuardDutyEKSRuntimeViaEventBridge(t *testing.T) {
	ev := mustDecodeOne(t, "guardduty_eks_runtime.json")
	require.Equal(t, Event{
		Source: SourceGuardDuty, Cluster: "prod",
		ObservedAt: time.Date(2026, 12, 8, 10, 4, 30, 0, time.UTC),
		Rule:       "Execution:Runtime/ReverseShell", Severity: "error",
		Namespace: "shop", Pod: "web-5d8f7c9b6-x2k4q", PodUID: "9b3f8a52-7c1d-4e0b-9a65-3f2d1c0b9e8a",
		Container: "web", Image: "registry.example.test/shop/web:1.4.2",
		Binary:  "/usr/bin/bash",
		Message: "A container process has established a reverse shell. (EKS cluster prod)",
	}, ev)
}

// A GuardDuty finding that is not about an EKS workload names nothing in the
// cluster: it is accepted and ignored, never attached to the cluster.
func TestDecode_GuardDutyNonEKSIsIgnored(t *testing.T) {
	b, err := decode(t, fixture(t, "guardduty_ec2.json"))
	require.NoError(t, err)
	require.Empty(t, b.Events)
	require.Equal(t, 1, b.Ignored)
}

func TestGuardDutyLevel(t *testing.T) {
	for sev, want := range map[float64]string{10: "critical", 9: "critical", 8.9: "error", 7: "error", 6.9: "warning", 4: "warning", 3.9: "notice", 1: "notice", 0: ""} {
		s := sev
		require.Equal(t, want, guardDutyLevel(&s), "%v", sev)
	}
	require.Empty(t, guardDutyLevel(nil), "no severity is unknown")
}

// A GuardDuty event that names a Deployment and no pod attaches to that
// workload when it is live, and is unmatched when it is not.
func TestDeliver_GuardDutyWorkloadOnly(t *testing.T) {
	r := newRig()
	var g map[string]any
	require.NoError(t, json.Unmarshal([]byte(fixture(t, "guardduty_eks_runtime.json")), &g))
	w := g["detail"].(map[string]any)["resource"].(map[string]any)["kubernetesDetails"].(map[string]any)["kubernetesWorkloadDetails"].(map[string]any)
	w["type"], w["name"] = "deployments", "web"
	body, _ := json.Marshal(g)
	c, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(string(body)))
	require.NoError(t, err)
	require.Equal(t, 1, c.Matched)
	require.Equal(t, "prod/deployment/shop/web", r.store.rows[0].AssetID)

	w["name"] = "absent"
	body, _ = json.Marshal(g)
	c, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(string(body)))
	require.NoError(t, err)
	require.Equal(t, 1, c.Unmatched, "a named workload that is not in the inventory is never the cluster")
}

// A Falco event cannot use a workload name to attach: only sensors whose own
// event states the owner may.
func TestNamedWorkload_OnlyOwnerStatingSensors(t *testing.T) {
	ev := Event{Source: SourceFalco, Namespace: "shop", Workload: "web", WorkloadKind: "Deployment"}
	_, _, ok := namedWorkload("prod", ev)
	require.False(t, ok)
	for _, src := range []string{SourceTetragon, SourceGuardDuty} {
		ev.Source = src
		id, _, ok := namedWorkload("prod", ev)
		require.True(t, ok)
		require.Equal(t, "prod/deployment/shop/web", id)
	}
}
