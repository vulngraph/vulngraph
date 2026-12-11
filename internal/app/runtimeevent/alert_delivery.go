package runtimeevent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/notify"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Delivery of runtime alerts (ADR 103). Promotion stores the alert-only
// finding in ClickHouse and enqueues a job keyed by its id; the job sends the
// alert and records that it went out. ClickHouse cannot join the enqueue's
// transaction, so a sweep re-finds an open alert-only finding from the last
// AlertRetryWindow that has no delivery record. Delivery is idempotent: a job
// for an alert already recorded sends nothing.

// AlertRetryWindow is how far back the sweep looks for an undelivered alert.
// An alert still undelivered after it is given up on: a page a day late helps
// nobody, and the finding is still listed.
const AlertRetryWindow = 24 * time.Hour

// deliveryRetention is how long a delivery record is kept: past the retry
// window, nothing reads it.
const deliveryRetention = 2 * AlertRetryWindow

// One sweep reads the window's alert-only findings a page at a time, drops the
// ones already delivered, and returns at most maxUndelivered: a noisy day
// that raised more than that is worked through over several sweeps (each
// sends a bounded batch and the next skips what it sent), never a sweep that
// fails and sends nothing. maxSweepPages bounds what one sweep reads.
const (
	undeliveredPage = 1000
	maxUndelivered  = 1000
	maxSweepPages   = 100
	// sweepReadBudget keeps the read well inside the sweep job's 2-minute
	// timeout, leaving time to enqueue what it found.
	sweepReadBudget = time.Minute
)

// ErrAlertNotSent is a delivery that no accepting channel took: the job is
// retried.
var ErrAlertNotSent = errors.New("runtimeevent: no alert channel delivered the runtime alert")

// ErrAlertFindingMissing is a job for a finding the store does not return yet.
var ErrAlertFindingMissing = errors.New("runtimeevent: runtime alert finding not found")

// AlertFindings is the slice of the finding service delivery needs.
type AlertFindings interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
	OpenAlertOnlySince(ctx context.Context, since time.Time, after string, limit int) ([]string, error)
}

// AlertNotifier sends a notification and reports who took it.
// *notify.Service implements it.
type AlertNotifier interface {
	DeliverCounted(ctx context.Context, n notify.Notification) (notify.DeliveryResult, error)
}

// DeliveryLedger records which runtime alerts were sent. *AlertDeliveryPGRepo
// implements it.
type DeliveryLedger interface {
	Delivered(ctx context.Context, findingIDs []string) (map[string]bool, error)
	RecordDelivered(ctx context.Context, findingID string, at time.Time) error
	PruneDelivered(ctx context.Context, before time.Time) error
}

// AlertDelivery sends runtime alerts.
type AlertDelivery struct {
	findings AlertFindings
	notify   AlertNotifier
	ledger   DeliveryLedger
	now      func() time.Time

	mu     sync.Mutex
	cursor string // where the next sweep resumes; "" is the start
}

// NewAlertDelivery builds the delivery service.
func NewAlertDelivery(findings AlertFindings, n AlertNotifier, ledger DeliveryLedger) *AlertDelivery {
	return &AlertDelivery{findings: findings, notify: n, ledger: ledger, now: time.Now}
}

// Deliver sends the alert for one alert-only finding unless it was sent
// already, and records it once a channel took it. An error means try again:
// the ledger or the finding could not be read, or every accepting channel
// failed. A finding that is resolved, or that no channel routes, is done.
func (d *AlertDelivery) Deliver(ctx context.Context, findingID string) error {
	sent, err := d.ledger.Delivered(ctx, []string{findingID})
	if err != nil {
		return fmt.Errorf("Deliver: %w", err)
	}
	if sent[findingID] {
		return nil
	}
	fs, err := d.findings.ByIDs(ctx, []string{findingID})
	if err != nil {
		return fmt.Errorf("Deliver: %w", err)
	}
	i := slices.IndexFunc(fs, func(f finding.Finding) bool { return f.ID == findingID })
	if i < 0 {
		return fmt.Errorf("Deliver %s: %w", findingID, ErrAlertFindingMissing)
	}
	f := fs[i]
	if !f.AlertOnly() || f.Resolved() {
		return nil
	}
	res, err := d.notify.DeliverCounted(ctx, alertNotification(f))
	if err != nil {
		return fmt.Errorf("Deliver: %w", err)
	}
	// One accepting channel that took it is enough to count it sent: a
	// retry would page again every channel that already delivered it, to
	// reach the one that failed, which shows the failure on its own status.
	if res.Eligible > 0 && res.Delivered == 0 {
		return fmt.Errorf("Deliver %s: %w", findingID, ErrAlertNotSent)
	}
	// The send happened: the record is written even if the job's context
	// ended during a slow channel, or the retry would send it again.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := d.ledger.RecordDelivered(recordCtx, findingID, d.now()); err != nil {
		// The alert went out; a retry sends it again. A duplicate page is
		// recoverable, a lost one is not.
		return fmt.Errorf("Deliver: record: %w", err)
	}
	return nil
}

// Undelivered returns up to maxUndelivered open alert-only findings from the
// last AlertRetryWindow with no delivery record, and prunes records past their
// retention. A failed prune is logged; the sweep goes on. A read error is an
// error; reaching a bound is logged and returns the batch so far.
//
// Each sweep resumes after the last id the previous one returned and wraps
// round to the start, so alerts that keep failing at the low end of the id
// range cannot starve the rest, and a sweep that stops at its page or time
// bound does not reread the same delivered ids next time. The cursor is per
// process: a restart, or another worker winning the sweep, starts again from
// the lowest id, which costs rereads, never a skipped alert.
func (d *AlertDelivery) Undelivered(ctx context.Context) ([]string, error) {
	logger := log.FromContext(ctx)
	began := d.now()
	if err := d.ledger.PruneDelivered(ctx, began.Add(-deliveryRetention)); err != nil {
		logger.Warn().Err(err).Msg("runtimeevent: old runtime alert delivery records not pruned")
	}
	since := began.Add(-AlertRetryWindow)
	d.mu.Lock()
	start := d.cursor
	d.mu.Unlock()
	var out []string
	after, wrapped := start, start == ""
	resume := func(next string) []string {
		d.mu.Lock()
		d.cursor = next
		d.mu.Unlock()
		return out
	}
	for range maxSweepPages {
		if d.now().Sub(began) > sweepReadBudget {
			logger.Warn().Dur("budget", sweepReadBudget).Int("alerts", len(out)).
				Msg("runtimeevent: runtime alert sweep read past its time budget; the next sweep resumes where this one stopped")
			return resume(after), nil
		}
		ids, err := d.findings.OpenAlertOnlySince(ctx, since, after, undeliveredPage)
		if err != nil {
			return nil, fmt.Errorf("Undelivered: %w", err)
		}
		if wrapped && start != "" {
			// Past the starting point again: this sweep has seen every id.
			ids = slices.DeleteFunc(ids, func(id string) bool { return id > start })
		}
		if len(ids) == 0 {
			if wrapped {
				return resume(""), nil
			}
			after, wrapped = "", true
			continue
		}
		sent, err := d.ledger.Delivered(ctx, ids)
		if err != nil {
			return nil, fmt.Errorf("Undelivered: %w", err)
		}
		for _, id := range ids {
			if sent[id] {
				continue
			}
			out = append(out, id)
			if len(out) == maxUndelivered {
				logger.Warn().Int("alerts", len(out)).
					Msg("runtimeevent: more unsent runtime alerts than one sweep sends; the rest go out on the next sweeps")
				return resume(id), nil
			}
		}
		after = ids[len(ids)-1]
		if len(ids) < undeliveredPage {
			if wrapped {
				return resume(""), nil
			}
			after, wrapped = "", true
		}
	}
	logger.Warn().Int("pages", maxSweepPages).Int("alerts", len(out)).
		Msg("runtimeevent: runtime alert sweep read its page bound; the next sweep resumes where this one stopped")
	return resume(after), nil
}

func alertNotification(f finding.Finding) notify.Notification {
	return notify.Notification{
		EventType: notify.EventRuntimeAlert,
		Severity:  notify.SeverityCritical,
		Title:     f.Title,
		Message:   "Alert only, not scored. " + f.Metadata["sensor"] + " reported a critical event on " + f.ResourceID + ".",
		Fields: []notify.Field{
			{Label: "Sensor", Value: f.Metadata["sensor"], Short: true},
			{Label: "Cluster", Value: f.Region, Short: true},
			{Label: "Resource", Value: f.ResourceID},
			{Label: "Rule", Value: f.Metadata["rule"]},
			{Label: "Key", Value: f.Metadata["runtime_events_key_id"], Short: true},
		},
	}
}
