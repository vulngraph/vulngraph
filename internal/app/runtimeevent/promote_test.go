package runtimeevent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/notify"
)

type fakeFindingWriter struct {
	mu       sync.Mutex
	stored   map[string]finding.Finding
	recorded []finding.Finding
	readErr  error
	writeErr error
}

func (f *fakeFindingWriter) ByIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	var out []finding.Finding
	for _, id := range ids {
		if x, ok := f.stored[id]; ok {
			out = append(out, x)
		}
	}
	return out, nil
}

func (f *fakeFindingWriter) RecordObserved(_ context.Context, fs []finding.Finding) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	if f.stored == nil {
		f.stored = map[string]finding.Finding{}
	}
	for _, x := range fs {
		f.stored[x.ID] = x
	}
	f.recorded = append(f.recorded, fs...)
	return nil
}

// fakeEnqueuer records the enqueued ids, and the alert each job would send.
type fakeEnqueuer struct {
	findings *fakeFindingWriter
	ids      []string
	sent     []notify.Notification
	err      error
}

func (f *fakeEnqueuer) EnqueueRuntimeAlerts(_ context.Context, ids []string) error {
	if f.err != nil {
		return f.err
	}
	f.ids = append(f.ids, ids...)
	for _, id := range ids {
		f.sent = append(f.sent, alertNotification(f.findings.stored[id]))
	}
	return nil
}

type fakeMarks struct {
	marks []Expectation
	err   error
}

func (f *fakeMarks) ForAssets(context.Context, []string, []RuleKey) ([]Expectation, error) {
	return f.marks, f.err
}

func critical(rule, priority, at string) string {
	return `{"rule":"` + rule + `","output":"o","priority":"` + priority + `","time":"` + at + `","output_fields":{"k8s.ns.name":"shop","k8s.pod.name":"web-5d8f7c9b6-x2k4q"}}`
}

func promoteRig(mode PromotionMode, marks Expectations) (*rig, *fakeFindingWriter, *fakeEnqueuer) {
	r := newRig()
	fw := &fakeFindingWriter{}
	fd := &fakeEnqueuer{findings: fw}
	r.svc.WithPromotion(mode, fw, fd, marks)
	return r, fw, fd
}

// Off by default: no finding and no alert, however critical the event.
func TestPromotion_OffByDefault(t *testing.T) {
	mode, err := ParsePromotionMode("")
	require.NoError(t, err)
	require.Equal(t, PromoteOff, mode)
	_, err = ParsePromotionMode("high")
	require.ErrorIs(t, err, ErrPromotionMode)

	r, fw, fd := promoteRig(mode, nil)
	_, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(critical("Shell", "Critical", "2026-12-08T10:25:00Z")))
	require.NoError(t, err)
	require.Empty(t, fw.recorded)
	require.Empty(t, fd.sent)
}

// A critical event that attached to an asset becomes one alert-only finding
// per asset, rule and hour, with the key's provenance, and one alert.
func TestPromotion_CriticalBecomesAlertOnlyFinding(t *testing.T) {
	r, fw, fd := promoteRig(PromoteCritical, nil)
	body := critical("Shell", "Critical", "2026-12-08T10:25:00Z") + "\n" +
		critical("Shell", "Emergency", "2026-12-08T10:26:00Z") + "\n" +
		critical("Noisy", "Error", "2026-12-08T10:25:00Z") + "\n" +
		`{"rule":"Host","output":"o","priority":"Alert","time":"2026-12-08T10:25:00Z","output_fields":{"k8s.ns.name":"gone","k8s.pod.name":"x"}}`
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(body))
	require.NoError(t, err)
	require.Len(t, fw.recorded, 1, "one per asset, rule and hour; error is not critical; an unmatched event raises nothing")
	f := fw.recorded[0]
	require.True(t, f.AlertOnly())
	require.True(t, strings.HasPrefix(f.ID, finding.AlertOnlyIDPrefix))
	require.Equal(t, finding.AlertOnlySource, f.Source)
	require.Equal(t, finding.AlertOnlyType, f.Type)
	require.Equal(t, finding.SeverityCritical, f.Severity)
	require.Equal(t, "prod/deployment/shop/web", f.ResourceID)
	require.Equal(t, "k8s_deployment", f.ResourceType)
	require.Equal(t, "key-a", f.Metadata["runtime_events_key_id"])
	require.Equal(t, "falco", f.Metadata["sensor"])
	require.Equal(t, "runtime_sensor:Shell", f.CheckID, "never the bare rule name")
	require.Len(t, fd.sent, 1)
	require.Equal(t, notify.EventRuntimeAlert, fd.sent[0].EventType)
	require.Zero(t, fd.sent[0].Score, "unscored")
	audited := 0
	for _, a := range r.audit.rows {
		if a.action == AuditActionPromoted {
			audited++
			require.Equal(t, "key-a", a.details["runtime_events_key_id"])
		}
	}
	require.Equal(t, 1, audited)

	// The same rule in the same hour again: already raised, no second alert.
	_, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(critical("Shell", "Critical", "2026-12-08T10:29:00Z")))
	require.NoError(t, err)
	require.Len(t, fd.sent, 1)
	// The next ingest hour is a new alert.
	r.svc.now = func() time.Time { return now.Add(time.Hour) }
	_, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(critical("Shell", "Critical", "2026-12-08T11:25:00Z")))
	require.NoError(t, err)
	require.Len(t, fd.sent, 2)
}

// A person's confirmed, unexpired mark holds back promotion for that asset and
// rule only; a proposed or lapsed mark does not.
func TestPromotion_ExpectedMarkHoldsBackOnlyItsRule(t *testing.T) {
	future := now.Add(24 * time.Hour)
	marks := &fakeMarks{marks: []Expectation{
		{AssetID: "prod/deployment/shop/web", Source: "falco", Rule: "Shell", Status: StatusConfirmed, ExpiresAt: future},
		{AssetID: "prod/deployment/shop/web", Source: "falco", Rule: "Proposed", Status: "proposed", ExpiresAt: future},
		{AssetID: "prod/deployment/shop/web", Source: "falco", Rule: "Lapsed", Status: StatusConfirmed, ExpiresAt: now.Add(-time.Hour)},
	}}
	r, fw, _ := promoteRig(PromoteCritical, marks)
	body := critical("Shell", "Critical", "2026-12-08T10:25:00Z") + "\n" + critical("Proposed", "Critical", "2026-12-08T10:25:00Z") +
		"\n" + critical("Lapsed", "Critical", "2026-12-08T10:25:00Z")
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(body))
	require.NoError(t, err)
	var rules []string
	for _, f := range fw.recorded {
		rules = append(rules, f.Metadata["rule"])
	}
	require.ElementsMatch(t, []string{"Proposed", "Lapsed"}, rules)

	// Marks that cannot be read hold nothing back.
	r, fw, _ = promoteRig(PromoteCritical, &fakeMarks{err: errors.New("pg down")})
	_, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(critical("Shell", "Critical", "2026-12-08T10:25:00Z")))
	require.NoError(t, err)
	require.Len(t, fw.recorded, 1)
}

// A key can raise at most the burst at once, whatever rule names it invents;
// the events themselves are still stored.
func TestPromotion_PerKeyBudget(t *testing.T) {
	r, fw, _ := promoteRig(PromoteCritical, nil)
	var b strings.Builder
	for i := range promotionBurst + 5 {
		b.WriteString(critical("rule-"+string(rune('a'+i%26))+string(rune('a'+i/26)), "Critical", "2026-12-08T10:25:00Z") + "\n")
	}
	c, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(b.String()))
	require.NoError(t, err)
	require.Equal(t, promotionBurst+5, c.Matched)
	require.Len(t, fw.recorded, promotionBurst)
}

// A failed dedupe read raises nothing and never fails the delivery.
func TestPromotion_ReadFailureRaisesNothing(t *testing.T) {
	r, fw, fd := promoteRig(PromoteCritical, nil)
	fw.readErr = errors.New("ch down")
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(critical("Shell", "Critical", "2026-12-08T10:25:00Z")))
	require.NoError(t, err)
	require.Empty(t, fw.recorded)
	require.Empty(t, fd.sent)
}

func TestPromotable(t *testing.T) {
	for _, tc := range []struct {
		ev   Event
		want bool
	}{
		{Event{Source: SourceFalco, Severity: "critical"}, true},
		{Event{Source: SourceFalco, Severity: "alert"}, true},
		{Event{Source: SourceSysdig, Severity: "emergency"}, false},
		{Event{Source: SourceFalco, Severity: "emergency"}, true},
		{Event{Source: SourceTetragon, Severity: "critical"}, true},
		{Event{Source: SourceFalco, Severity: "error"}, false},
		{Event{Source: SourceFalco, Severity: ""}, false},
		{Event{Source: SourceGuardDuty, Severity: "critical"}, false},
		{Event{Source: SourceDrift, Severity: "critical"}, false},
	} {
		require.Equal(t, tc.want, Promotable(tc.ev), "%+v", tc.ev)
	}
}

func TestTetragonSeverityFromPolicyTags(t *testing.T) {
	require.Equal(t, "critical", tetragonSeverity([]string{"observability", "Severity:Critical"}))
	require.Equal(t, "critical", tetragonSeverity([]string{"critical"}))
	require.Empty(t, tetragonSeverity([]string{"high", "severity:high"}))
	require.Empty(t, tetragonSeverity(nil))
}

// The key holder names the rule. Used bare as the check id, a rule named like a
// real check would fail that compliance control and join its cluster.
func TestPromotion_RuleNameIsNeverACheckID(t *testing.T) {
	r, fw, fd := promoteRig(PromoteCritical, nil)
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(critical("aws-s3-public-bucket", "Critical", "2026-12-08T10:25:00Z")))
	require.NoError(t, err)
	require.Len(t, fw.recorded, 1)
	require.Equal(t, "runtime_sensor:aws-s3-public-bucket", fw.recorded[0].CheckID)
	require.Equal(t, "aws-s3-public-bucket", fw.recorded[0].Metadata["rule"])
	require.Equal(t, "aws-s3-public-bucket", fd.sent[0].Fields[3].Value, "the alert names the sensor's rule")
}

// A finding that could not be stored raised nothing, so it is not charged to
// the key's budget: the same burst can still be raised once storage is back.
func TestPromotion_FailedWriteSpendsNoBudget(t *testing.T) {
	r, fw, fd := promoteRig(PromoteCritical, nil)
	var b strings.Builder
	for i := range promotionBurst {
		b.WriteString(critical("rule-"+string(rune('a'+i%26))+string(rune('a'+i/26)), "Critical", "2026-12-08T10:25:00Z") + "\n")
	}
	fw.writeErr = errors.New("ch down")
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(b.String()))
	require.NoError(t, err, "the events are stored; promotion is best-effort")
	require.Empty(t, fd.ids)

	fw.writeErr = nil
	_, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(b.String()))
	require.NoError(t, err)
	require.Len(t, fw.recorded, promotionBurst, "the whole burst is still there")
	require.Len(t, fd.ids, promotionBurst)
}

// The alert job could not be enqueued: the finding is stored and the delivery
// succeeds; the delivery sweep finds the unsent alert (TestAlertDelivery_Undelivered).
func TestPromotion_EnqueueFailureKeepsTheFinding(t *testing.T) {
	r, fw, fd := promoteRig(PromoteCritical, nil)
	fd.err = errors.New("pg down")
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(critical("Shell", "Critical", "2026-12-08T10:25:00Z")))
	require.NoError(t, err)
	require.Len(t, fw.recorded, 1)
	require.Empty(t, fd.ids)
}

// An event older than maxPromotionAge at ingest is stored and raises nothing,
// and the hour that keys an alert is the ingest's: a replayed backlog of
// past hours raises at most one alert per rule now, not one per past hour.
func TestPromotion_ReplayedBacklogRaisesOnce(t *testing.T) {
	r, fw, _ := promoteRig(PromoteCritical, nil)
	r.svc.now = func() time.Time { return time.Date(2026, 12, 8, 11, 5, 0, 0, time.UTC) }
	body := critical("Shell", "Critical", "2026-12-08T10:00:00Z") + "\n" + critical("Shell", "Critical", "2026-12-07T09:00:00Z") + "\n" +
		critical("Shell", "Critical", "2026-12-08T10:55:00Z") + "\n" + critical("Shell", "Critical", "2026-12-08T11:02:00Z")
	c, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(body))
	require.NoError(t, err)
	require.Equal(t, 4, c.Matched, "every event is stored")
	require.Len(t, fw.recorded, 1, "two recent events in two sensor hours but one ingest hour: one alert; the old ones raise none")
	require.Equal(t, "2026-12-08T11:00:00Z", fw.recorded[0].Metadata["bucket_hour"])
}
