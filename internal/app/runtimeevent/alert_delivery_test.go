package runtimeevent

import (
	"context"
	"errors"
	"fmt"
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
	pages   int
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

// OpenAlertOnlySince pages f.open, which is kept in id order.
func (f *fakeAlertFindings) OpenAlertOnlySince(_ context.Context, _ time.Time, after string, limit int) ([]string, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	f.pages++
	var out []string
	for _, id := range f.open {
		if id > after && len(out) < limit {
			out = append(out, id)
		}
	}
	return out, nil
}

type fakeNotifier struct {
	sent   []notify.Notification
	res    notify.DeliveryResult
	err    error
	onSend func()
}

func (f *fakeNotifier) DeliverCounted(_ context.Context, n notify.Notification) (notify.DeliveryResult, error) {
	if f.err != nil {
		return notify.DeliveryResult{}, f.err
	}
	f.sent = append(f.sent, n)
	if f.onSend != nil {
		f.onSend()
	}
	return f.res, nil
}

type fakeLedger struct {
	sent      map[string]bool
	recordErr error
	pruned    time.Time
	recordCtx error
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

func (f *fakeLedger) RecordDelivered(ctx context.Context, id string, _ time.Time) error {
	f.recordCtx = ctx.Err()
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

// A noisy day: more alert-only findings in the window than one sweep sends,
// most of them delivered already. Delivered ones never take a slot, the sweep
// sends a bounded batch instead of failing, and the next sweep sends the rest.
func TestAlertDelivery_UndeliveredPagesPastDeliveredAndTheCap(t *testing.T) {
	d, fs, _, l := deliveryRig()
	for i := range 3500 {
		id := fmt.Sprintf("rt-%05d", i)
		fs.open = append(fs.open, id)
		if i < 2000 {
			l.sent[id] = true
		}
	}
	ids, err := d.Undelivered(context.Background())
	require.NoError(t, err, "over the cap is a bounded batch, never a failed sweep")
	require.Len(t, ids, maxUndelivered)
	require.Equal(t, "rt-02000", ids[0], "delivered findings are skipped before the cap")
	for _, id := range ids {
		l.sent[id] = true
	}
	ids, err = d.Undelivered(context.Background())
	require.NoError(t, err)
	require.Len(t, ids, 500)
	require.Equal(t, "rt-03000", ids[0])
}

// The job's context ending during a slow send does not lose the record, or
// the retry would page everyone again. One channel delivering, of two that
// accept it, counts as sent.
func TestAlertDelivery_RecordSurvivesCancel(t *testing.T) {
	d, _, n, l := deliveryRig()
	ctx, cancel := context.WithCancel(context.Background())
	n.onSend = cancel
	n.res = notify.DeliveryResult{Eligible: 2, Delivered: 1}
	require.NoError(t, d.Deliver(ctx, "rt-1"))
	require.NoError(t, l.recordCtx, "the record is written under a live context")
	require.True(t, l.sent["rt-1"])
}

// Alerts at the low end of the id range that keep failing cannot starve the
// rest: each sweep resumes after the last id it returned, and wraps round.
func TestAlertDelivery_UndeliveredRotates(t *testing.T) {
	d, fs, _, _ := deliveryRig()
	for i := range 1500 {
		fs.open = append(fs.open, fmt.Sprintf("rt-%05d", i))
	}
	first, err := d.Undelivered(context.Background())
	require.NoError(t, err)
	require.Len(t, first, maxUndelivered)
	require.Equal(t, "rt-00999", first[len(first)-1])

	// None of them was delivered (every send keeps failing): the next sweep
	// still reaches the higher ids first, then wraps.
	second, err := d.Undelivered(context.Background())
	require.NoError(t, err)
	require.Len(t, second, maxUndelivered)
	require.Equal(t, "rt-01000", second[0])
	require.Equal(t, "rt-01499", second[499])
	require.Equal(t, "rt-00000", second[500], "wrapped round to the start")
}

// The read stops at its time budget, well inside the sweep job's timeout,
// returns what it has, and the next sweep resumes where it stopped.
func TestAlertDelivery_UndeliveredTimeBudget(t *testing.T) {
	d, fs, _, l := deliveryRig()
	for i := range 5000 {
		id := fmt.Sprintf("rt-%05d", i)
		fs.open = append(fs.open, id)
		if i%10 != 0 {
			l.sent[id] = true
		}
	}
	clock := now
	d.now = func() time.Time { clock = clock.Add(25 * time.Second); return clock }
	ids, err := d.Undelivered(context.Background())
	require.NoError(t, err)
	require.Equal(t, 2, fs.pages, "the third page would start past the one-minute budget")
	require.Len(t, ids, 200)
	require.Equal(t, "rt-01990", ids[len(ids)-1])
	next, err := d.Undelivered(context.Background())
	require.NoError(t, err)
	require.Equal(t, "rt-02000", next[0], "resumes after the stop")
}
