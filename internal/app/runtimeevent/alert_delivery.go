package runtimeevent

import (
	"context"
	"errors"
	"fmt"
	"slices"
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

// maxUndelivered bounds one sweep's read. The promotion budget keeps the real
// number far below it; reaching it fails the sweep rather than dropping alerts.
const maxUndelivered = 10_000

// ErrAlertNotSent is a delivery that no accepting channel took: the job is
// retried.
var ErrAlertNotSent = errors.New("runtimeevent: no alert channel delivered the runtime alert")

// ErrAlertFindingMissing is a job for a finding the store does not return yet.
var ErrAlertFindingMissing = errors.New("runtimeevent: runtime alert finding not found")

// AlertFindings is the slice of the finding service delivery needs.
type AlertFindings interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
	OpenAlertOnlySince(ctx context.Context, since time.Time, limit int) ([]string, error)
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
	if res.Eligible > 0 && res.Delivered == 0 {
		return fmt.Errorf("Deliver %s: %w", findingID, ErrAlertNotSent)
	}
	if err := d.ledger.RecordDelivered(ctx, findingID, d.now()); err != nil {
		// The alert went out; a retry sends it again. A duplicate page is
		// recoverable, a lost one is not.
		return fmt.Errorf("Deliver: record: %w", err)
	}
	return nil
}

// Undelivered returns the open alert-only findings from the last
// AlertRetryWindow with no delivery record, and prunes records past their
// retention. A failed prune is logged; the sweep goes on.
func (d *AlertDelivery) Undelivered(ctx context.Context) ([]string, error) {
	now := d.now()
	if err := d.ledger.PruneDelivered(ctx, now.Add(-deliveryRetention)); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("runtimeevent: old runtime alert delivery records not pruned")
	}
	ids, err := d.findings.OpenAlertOnlySince(ctx, now.Add(-AlertRetryWindow), maxUndelivered)
	if err != nil {
		return nil, fmt.Errorf("Undelivered: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	sent, err := d.ledger.Delivered(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("Undelivered: %w", err)
	}
	return slices.DeleteFunc(ids, func(id string) bool { return sent[id] }), nil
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
