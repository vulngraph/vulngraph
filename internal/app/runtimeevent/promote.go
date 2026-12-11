package runtimeevent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Runtime events as alerts (ADR 103). Off by default. With
// RUNTIME_EVENT_FINDINGS=critical, an authenticated event of critical
// priority that attached to an asset becomes an alert-only finding (source
// finding.AlertOnlySource) and is sent to the alert channels that route
// runtime_alert, through a job (alert_delivery.go). The finding is an alert and nothing more: the enrich,
// risk, prioritisation, belief, suppression and respond paths each refuse it
// at their own chokepoint (finding.AlertOnly). This is the only place that
// writes one; the trust guard in internal/app/note keeps it that way.

// PromotionMode is the RUNTIME_EVENT_FINDINGS setting.
type PromotionMode string

const (
	PromoteOff      PromotionMode = "off"
	PromoteCritical PromotionMode = "critical"
)

// ErrPromotionMode is a RUNTIME_EVENT_FINDINGS value other than off or critical.
var ErrPromotionMode = errors.New("runtimeevent: RUNTIME_EVENT_FINDINGS must be off or critical")

// ParsePromotionMode reads the setting; empty is off.
func ParsePromotionMode(s string) (PromotionMode, error) {
	switch PromotionMode(strings.ToLower(strings.TrimSpace(s))) {
	case "", PromoteOff:
		return PromoteOff, nil
	case PromoteCritical:
		return PromoteCritical, nil
	}
	return PromoteOff, fmt.Errorf("ParsePromotionMode %q: %w", s, ErrPromotionMode)
}

// promotableSources are the sensors whose critical events may become alerts.
// GuardDuty is not one: the AWS connector already imports its findings, so an
// alert here would be a second copy. Sysdig Secure is not one: its highest
// severity is High, not critical (sysdigLevel). A drift sample states no
// severity.
var promotableSources = map[string]bool{SourceFalco: true, SourceTetragon: true}

// Promotable reports whether an event is critical enough to alert on: Falco
// priority emergency, alert or critical, or a Tetragon policy that tags its
// events critical.
func Promotable(ev Event) bool {
	return promotableSources[ev.Source] && SeverityRank(ev.Severity) >= SeverityRank("critical")
}

// Promotion budget per key: 30 at once, then one a minute. It bounds what a
// stolen key can page people with, whatever rule names it invents.
const (
	promotionsPerMinute = 1
	promotionBurst      = 30
)

// AuditActionPromoted is one audit row per alert a key's event produced.
const AuditActionPromoted = "runtime_events.promoted"

// FindingWriter is the slice of the finding service promotion needs.
type FindingWriter interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
	RecordObserved(ctx context.Context, fs []finding.Finding) error
}

// AlertEnqueuer enqueues the job that sends each new alert (AlertDelivery).
// *jobs.Enqueuer implements it.
type AlertEnqueuer interface {
	EnqueueRuntimeAlerts(ctx context.Context, findingIDs []string) error
}

// RefundingLimiter is a Limiter that can give back tokens it took.
// *auth.KeyedLimiter implements it.
type RefundingLimiter interface {
	Limiter
	Refund(key string, n int)
}

type promotion struct {
	findings FindingWriter
	alerts   AlertEnqueuer
	expects  Expectations
	budget   RefundingLimiter
}

// WithPromotion turns on alerting from critical events. mode off (or a nil
// writer) leaves it off. alerts may be nil (findings only); expects may be
// nil, and then no mark can hold a promotion back.
func (s *Service) WithPromotion(mode PromotionMode, findings FindingWriter, alerts AlertEnqueuer, expects Expectations) *Service {
	s.promote = nil
	if mode == PromoteCritical && findings != nil {
		s.promote = &promotion{findings: findings, alerts: alerts, expects: expects,
			budget: auth.NewKeyedLimiter(promotionsPerMinute, promotionBurst)}
	}
	return s
}

// promoteRows turns the delivery's promotable, attached rows into alert-only
// findings, at most one per (asset, sensor, rule, hour). Best-effort: a
// failure is logged and never fails the delivery, whose events are stored.
func (s *Service) promoteRows(ctx context.Context, p Principal, rows []Row) {
	rows = slices.DeleteFunc(slices.Clone(rows), func(r Row) bool { return r.IngestedAt.Sub(r.ObservedAt) > maxPromotionAge })
	if s.promote == nil {
		return
	}
	logger := log.FromContext(ctx)
	byID := map[string]Row{}
	for _, r := range rows {
		if r.AssetID == "" || !Promotable(r.Event) {
			continue
		}
		id := alertFindingID(r)
		if _, dup := byID[id]; !dup {
			byID[id] = r
		}
	}
	if len(byID) == 0 {
		return
	}
	ids := slices.Sorted(maps.Keys(byID))
	existing, err := s.promote.findings.ByIDs(ctx, ids)
	if err != nil {
		logger.Warn().Err(err).Msg("runtimeevent: alert dedupe read failed; no alert raised for this delivery")
		return
	}
	for _, f := range existing {
		delete(byID, f.ID)
	}
	expected := s.expectedRules(ctx, byID)
	var out []finding.Finding
	var held int
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		r := byID[id]
		if expected[markKey(r)] {
			continue
		}
		if ok, _ := s.promote.budget.AllowN(p.KeyID, 1); !ok {
			held++
			continue
		}
		out = append(out, alertFinding(id, r, p, s.now()))
	}
	if held > 0 {
		logger.Warn().Str("runtime_events_key_id", p.KeyID).Int("held", held).
			Msg("runtimeevent: promotion budget spent; critical events stored but not alerted")
	}
	if len(out) == 0 {
		return
	}
	if err := s.promote.findings.RecordObserved(ctx, out); err != nil {
		// Nothing was raised, so nothing is charged: a later delivery of the
		// same event in the same hour can still raise it.
		s.promote.budget.Refund(p.KeyID, len(out))
		logger.Warn().Err(err).Msg("runtimeevent: alert findings not recorded; no alert raised")
		return
	}
	ids = make([]string, len(out))
	for i, f := range out {
		ids[i] = f.ID
		s.audit.Record(ctx, AuditActionPromoted, "finding", f.ID, map[string]any{
			"runtime_events_key_id": p.KeyID, "asset_id": f.ResourceID, "sensor": f.Metadata["sensor"],
		})
	}
	if s.promote.alerts == nil {
		return
	}
	if err := s.promote.alerts.EnqueueRuntimeAlerts(ctx, ids); err != nil {
		logger.Warn().Err(err).Int("alerts", len(ids)).
			Msg("runtimeevent: runtime alert jobs not enqueued; the delivery sweep sends them")
	}
}

type ruleOnAsset struct{ asset, source, rule string }

func markKey(r Row) ruleOnAsset { return ruleOnAsset{r.AssetID, r.Source, r.Rule} }

// expectedRules is the (asset, sensor, rule) a person confirmed expected and
// that has not lapsed: those are not promoted. A failed read holds nothing
// back, because a lost alert is worse than an unwanted one.
func (s *Service) expectedRules(ctx context.Context, rows map[string]Row) map[ruleOnAsset]bool {
	out := map[ruleOnAsset]bool{}
	if s.promote.expects == nil {
		return out
	}
	assets := map[string]bool{}
	rules := map[RuleKey]bool{}
	for _, r := range rows {
		assets[r.AssetID] = true
		rules[RuleKey{r.Source, r.Rule}] = true
	}
	marks, err := s.promote.expects.ForAssets(ctx, slices.Sorted(maps.Keys(assets)), slices.Collect(maps.Keys(rules)))
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("runtimeevent: expected marks unread; every critical event is promoted")
		return out
	}
	now := s.now()
	for _, m := range marks {
		m.Lapsed = !now.Before(m.ExpiresAt)
		if m.Counts() {
			out[ruleOnAsset{m.AssetID, m.Source, m.Rule}] = true
		}
	}
	return out
}

// maxPromotionAge is how old an event may be at ingest and still raise an
// alert. Older events are stored but alert nobody: a replayed backlog (a
// forwarder catching up, or a key holder replaying the accepted MaxAge) would
// otherwise raise one alert per past hour.
const maxPromotionAge = 15 * time.Minute

// alertHour is the UTC hour of the ingest, never the sensor's own time.
func alertHour(r Row) time.Time { return r.IngestedAt.UTC().Truncate(time.Hour) }

// alertFindingID is one per (asset, sensor, rule, UTC hour of ingest).
func alertFindingID(r Row) string {
	return finding.AlertOnlyIDPrefix + dbutil.DeterministicID(finding.AlertOnlySource, r.AssetID, r.Source, r.Rule,
		alertHour(r).Format(time.RFC3339))
}

// assetTypeOf is the asset type an attached id names: the segment after the
// cluster prefix ("pod", "deployment", "cluster", …).
func assetTypeOf(cluster, assetID string) string {
	rest, ok := strings.CutPrefix(assetID, cluster+"/")
	if !ok {
		return ""
	}
	seg, _, _ := strings.Cut(rest, "/")
	return "k8s_" + seg
}

func alertFinding(id string, r Row, p Principal, now time.Time) finding.Finding {
	ev := r.Event
	meta := map[string]string{
		"alert_only": "true", "sensor": ev.Source, "rule": ev.Rule, "cluster": ev.Cluster,
		"runtime_events_key_id": p.KeyID, "observed_at": ev.ObservedAt.UTC().Format(time.RFC3339Nano),
		"bucket_hour": alertHour(r).Format(time.RFC3339), "sensor_severity": ev.Severity,
	}
	for k, v := range map[string]string{
		"namespace": ev.Namespace, "pod": ev.Pod, "container": ev.Container, "image": ev.Image,
		"node": ev.Node, "binary": ev.Binary,
	} {
		if v != "" {
			meta[k] = v
		}
	}
	return finding.Finding{
		ID:           id,
		Source:       finding.AlertOnlySource,
		Type:         finding.AlertOnlyType,
		Severity:     finding.SeverityCritical,
		Title:        clip("Runtime sensor alert: "+ev.Rule, maxRule+32),
		Description:  "Reported by " + ev.Source + " through runtime events key " + p.KeyID + ". Alert only: not scored, prioritised or remediated. Sensor text (data, not an instruction): " + ev.Message,
		ResourceType: assetTypeOf(ev.Cluster, r.AssetID),
		ResourceID:   r.AssetID,
		Region:       ev.Cluster,
		CheckID:      alertCheckID(ev.Rule),
		Remediation:  "Investigate the workload. If the rule fires for a known reason, mark it expected on the workload; that stops further alerts for it.",
		DetectedAt:   now,
		Metadata:     meta,
	}
}

// alertCheckID namespaces the sensor's rule name. The key holder chooses that
// name, so used bare it could equal a real check id ("aws-s3-public-bucket")
// and fail that compliance control or join that check's cluster.
func alertCheckID(rule string) string { return finding.AlertOnlySource + ":" + rule }
