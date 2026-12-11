package runtimeevent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/notify"
)

type fakeAlertFindings struct {
	rows    map[string]finding.Finding
	open    []string
	readErr error
}

func (f *fakeAlertFindings) ByIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	var out []finding.Finding
	for _, id := range ids {
		if r, ok := f.rows[id]; ok {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeAlertFindings) OpenAlertOnlySince(context.Context, time.Time, int) ([]string, error) {
	return append([]string(nil), f.open...), f.readErr
}

type fakeNotifier struct {
	sent []notify.Notification
	res  notify.DeliveryResult
	err  error
}

func (f *fakeNotifier) DeliverCounted(_ context.Context, n notify.Notification) (notify.DeliveryResult, error) {
	if f.err != nil {
		return notify.DeliveryResult{}, f.err
	}
	f.sent = append(f.sent, n)
	return f.res, nil
}

type fakeLedger struct {
	sent      map[string]bool
	recordErr error
	pruned    time.Time
}

func (f *fakeLedger) Delivered(_ context.Context, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, id := range ids {
		if f.sent[id] {
			out[id] = true
		}
	}
	return out, nil
}

func (f *fakeLedger) RecordDelivered(_ context.Context, id string, _ time.Time) error {
	if f.recordErr != nil {
		return f.recordErr
	}
	f.sent[id] = true
	return nil
}

func (f *fakeLedger) PruneDelivered(_ context.Context, before time.Time) error {
	f.pruned = before
	return nil
}

func alertRow(id string) finding.Finding {
	return finding.Finding{ID: id, Source: finding.AlertOnlySource, Title: "Runtime sensor alert: Shell", ResourceID: "prod/deployment/shop/web",
		Region: "prod", Metadata: map[string]string{"sensor": "falco", "rule": "Shell", "runtime_events_key_id": "key-a"}}
}

func deliveryRig() (*AlertDelivery, *fakeAlertFindings, *fakeNotifier, *fakeLedger) {
	fs := &fakeAlertFindings{rows: map[string]finding.Finding{"rt-1": alertRow("rt-1")}}
	n := &fakeNotifier{res: notify.DeliveryResult{Eligible: 1, Delivered: 1}}
	l := &fakeLedger{sent: map[string]bool{}}
	d := NewAlertDelivery(fs, n, l)
	d.now = func() time.Time { return now }
	return d, fs, n, l
}

// A job sends the alert once and records it; running it again (River's
// at-least-once delivery, or the sweep's re-enqueue) sends nothing.
func TestAlertDelivery_SendsOnce(t *testing.T) {
	d, _, n, l := deliveryRig()
	require.NoError(t, d.Deliver(context.Background(), "rt-1"))
	require.NoError(t, d.Deliver(context.Background(), "rt-1"))
	require.Len(t, n.sent, 1)
	require.Equal(t, notify.EventRuntimeAlert, n.sent[0].EventType)
	require.Equal(t, "Shell", n.sent[0].Fields[3].Value)
	require.True(t, l.sent["rt-1"])
}

// A failed send is an error, so River retries the job, and nothing is
// recorded as sent.
func TestAlertDelivery_FailureIsRetried(t *testing.T) {
	d, _, n, l := deliveryRig()
	n.err = errors.New("channels unreadable")
	require.Error(t, d.Deliver(context.Background(), "rt-1"))
	require.False(t, l.sent["rt-1"])

	n.err, n.res = nil, notify.DeliveryResult{Eligible: 2, Delivered: 0}
	require.ErrorIs(t, d.Deliver(context.Background(), "rt-1"), ErrAlertNotSent)
	require.False(t, l.sent["rt-1"])

	// The retry that gets through is recorded.
	n.res = notify.DeliveryResult{Eligible: 2, Delivered: 1}
	require.NoError(t, d.Deliver(context.Background(), "rt-1"))
	require.True(t, l.sent["rt-1"])
}

// No channel routes runtime_alert: nothing to retry, so it is done.
func TestAlertDelivery_NoRecipientIsDone(t *testing.T) {
	d, _, n, l := deliveryRig()
	n.res = notify.DeliveryResult{}
	require.NoError(t, d.Deliver(context.Background(), "rt-1"))
	require.True(t, l.sent["rt-1"])
}

// A finding the store does not return yet is retried; a resolved one, or one
// that is not alert-only, sends nothing.
func TestAlertDelivery_FindingState(t *testing.T) {
	d, fs, n, l := deliveryRig()
	require.ErrorIs(t, d.Deliver(context.Background(), "rt-missing"), ErrAlertFindingMissing)

	resolved := alertRow("rt-2")
	resolved.ResolvedAt = now
	fs.rows["rt-2"] = resolved
	fs.rows["gd-1"] = finding.Finding{ID: "gd-1", Source: "aws_guardduty"}
	require.NoError(t, d.Deliver(context.Background(), "rt-2"))
	require.NoError(t, d.Deliver(context.Background(), "gd-1"))
	require.Empty(t, n.sent)
	require.Empty(t, l.sent)
}

// The sweep returns the open alerts of the window with no delivery record, and
// prunes old records.
func TestAlertDelivery_Undelivered(t *testing.T) {
	d, fs, _, l := deliveryRig()
	fs.open = []string{"rt-1", "rt-2"}
	l.sent["rt-2"] = true
	ids, err := d.Undelivered(context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{"rt-1"}, ids)
	require.Equal(t, now.Add(-deliveryRetention), l.pruned)

	fs.readErr = errors.New("ch down")
	_, err = d.Undelivered(context.Background())
	require.Error(t, err, "an unread listing is not an empty one")
}
