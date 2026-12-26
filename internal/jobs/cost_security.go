package jobs

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/costdata"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// costAnomalySource is the finding source of security spend anomalies
// (costdata.SecurityFindingSource). Declared beside the finding literal so
// coverage.DeclaredSources, which reads it here, sees it.
const costAnomalySource = "aws_cost_anomaly"

// CostSecurity runs the security spend rules. *costdata.Service implements it.
type CostSecurity interface {
	SecurityAnomalies(ctx context.Context) (costdata.SecurityReport, error)
}

// CostSecurityFindings is the slice of finding.Service the security spend
// findings need: the GuardDuty findings to correlate, and the stored versions
// a person may already have resolved.
type CostSecurityFindings interface {
	List(ctx context.Context, f finding.Filter) ([]finding.Finding, error)
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
	RecordObserved(ctx context.Context, findings []finding.Finding) error
}

// GuardDuty correlation bounds: each search reads at most this many pages of
// guardDutyPageLimit findings, so a noisy detector cannot stall the job.
const (
	guardDutyPageLimit = 200
	guardDutyMaxPages  = 5
	// maxRelated caps the related GuardDuty ids listed on one finding.
	maxRelated = 10
)

// guardDutySearches are the GuardDuty check-id fragments read for each
// threat. Mining: GuardDuty's CryptoCurrency family and the bitcoin-domain
// Impact types. LLMjacking runs on stolen credentials, and GuardDuty has no
// Bedrock-specific type, so it is the IAM credential families
// (UnauthorizedAccess:, CredentialAccess:, Discovery:, Impact:, Persistence:
// IAMUser/*, and the AttackSequence:IAM types) plus any finding whose title
// names Bedrock.
var guardDutySearches = map[string][]string{
	costdata.ThreatCryptomining: {"CryptoCurrency:", "BitcoinDomainRequest"},
	costdata.ThreatLLMjacking:   {"IAMUser/", "AttackSequence:IAM", "Bedrock"},
}

// relatedGuardDuty matches one threat's GuardDuty findings to anomalies.
type relatedGuardDuty struct {
	findings []finding.Finding
	// unread says why the read is incomplete or failed: "" when complete.
	unread string
}

// recordSecurityFindings evaluates the security spend rules and records each
// anomaly as a finding. Best-effort like the rest of the run: a failure is
// logged and the next run retries. A report that judged nothing records
// nothing; its status is what serve shows.
func (w *CostCollectWorker) recordSecurityFindings(ctx context.Context) {
	if w.deps.Security == nil || w.deps.Findings == nil {
		return
	}
	logger := log.FromContext(ctx)
	rep, err := w.deps.Security.SecurityAnomalies(ctx)
	if err != nil {
		logger.Error().Err(err).Msg("cost security: rules could not run; no spend anomaly findings this run")
		return
	}
	logger.Info().Str("status", rep.Status).Str("reason", rep.Reason).
		Int("accounts", rep.AccountsEvaluated).Int("anomalies", len(rep.Anomalies)).
		Msg("cost security: spend rules evaluated")
	if len(rep.Anomalies) == 0 {
		return
	}
	related := map[string]relatedGuardDuty{}
	for threat := range guardDutySearches {
		related[threat] = w.readGuardDuty(ctx, threat)
	}
	now := time.Now()
	found := make([]finding.Finding, 0, len(rep.Anomalies))
	for _, a := range rep.Anomalies {
		found = append(found, costAnomalyFinding(a, related[a.Threat], now))
	}
	found, err = w.withoutResolvedRepeats(ctx, found)
	if err != nil {
		logger.Warn().Err(err).Msg("cost security: stored findings unreadable; nothing recorded this run")
		return
	}
	if len(found) == 0 {
		return
	}
	if err := w.deps.Findings.RecordObserved(ctx, found); err != nil {
		logger.Error().Err(err).Int("findings", len(found)).Msg("cost security: findings could not be recorded")
		return
	}
	enqueueEnrich(ctx, found)
}

// withoutResolvedRepeats drops a finding a person resolved when this run
// reports the same day's spend again: recording it would reopen it on the
// same evidence. A later anomalous day reopens it.
func (w *CostCollectWorker) withoutResolvedRepeats(ctx context.Context, found []finding.Finding) ([]finding.Finding, error) {
	ids := make([]string, len(found))
	for i, f := range found {
		ids[i] = f.ID
	}
	stored, err := w.deps.Findings.ByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("withoutResolvedRepeats: %w", err)
	}
	resolvedOn := map[string]string{}
	for _, f := range stored {
		if f.Resolved() {
			resolvedOn[f.ID] = f.Metadata[costMetaObservedDate]
		}
	}
	out := found[:0]
	for _, f := range found {
		if day, ok := resolvedOn[f.ID]; ok && day == f.Metadata[costMetaObservedDate] {
			continue
		}
		out = append(out, f)
	}
	return out, nil
}

// readGuardDuty reads the open GuardDuty findings a threat's anomalies are
// matched against.
func (w *CostCollectWorker) readGuardDuty(ctx context.Context, threat string) relatedGuardDuty {
	var out relatedGuardDuty
	seen := map[string]bool{}
	for _, search := range guardDutySearches[threat] {
		cursor := ""
		for page := 0; ; page++ {
			if page == guardDutyMaxPages {
				out.unread = fmt.Sprintf("truncated: more than %d GuardDuty findings match %q", guardDutyMaxPages*guardDutyPageLimit, search)
				break
			}
			batch, err := w.deps.Findings.List(ctx, finding.Filter{Source: guardDutySource, Search: search, Limit: guardDutyPageLimit, Cursor: cursor})
			if err != nil {
				log.FromContext(ctx).Warn().Err(err).Str("threat", threat).Msg("cost security: GuardDuty findings unreadable; anomalies record no correlation")
				return relatedGuardDuty{unread: "GuardDuty findings could not be read"}
			}
			for _, f := range batch {
				if !f.Resolved() && !seen[f.ID] {
					seen[f.ID] = true
					out.findings = append(out.findings, f)
				}
			}
			if len(batch) < guardDutyPageLimit {
				break
			}
			cursor = finding.EncodeCursor(batch[len(batch)-1], false)
		}
	}
	return out
}

// Metadata keys of a security spend finding.
const (
	costMetaRule          = "cost_rule"
	costMetaThreat        = "threat"
	costMetaObservedDate  = "observed_date"
	costMetaGuardDuty     = "related_guardduty"
	costMetaGuardDutyType = "related_guardduty_types"
	// costMetaGuardDutyNoWhen lists same-account GuardDuty findings stored
	// without GuardDuty's update time, whose window is unknown.
	costMetaGuardDutyNoWhen = "related_guardduty_window_unknown"
	costMetaCorrelation     = "guardduty_correlation"
	costMetaPrincipal       = "principal"
	costMetaPrincipalNote   = "principal_note"
)

// principalNotFromCost is said whenever no related GuardDuty finding names a
// principal: Cost Explorer reports spend per account and usage type, never
// who made the calls.
const principalNotFromCost = "Cost data does not name a principal; find it in CloudTrail for this account and region (Bedrock InvokeModel* or EC2 RunInstances events on the observed dates)."

// costAnomalyFinding renders an anomaly as a finding. Its id is stable per
// account, region, family, rule and subject, so a rule firing again updates
// the same finding.
func costAnomalyFinding(a costdata.SecurityAnomaly, gd relatedGuardDuty, now time.Time) finding.Finding {
	region := a.Region
	if !a.RegionKnown {
		region = "unknown:" + a.RegionCode
	}
	meta := map[string]string{
		costMetaRule:         a.Rule,
		costMetaThreat:       a.Threat,
		"family":             a.Family,
		"account_id":         a.AccountID,
		"region_known":       strconv.FormatBool(a.RegionKnown),
		"usage_types":        strings.Join(a.UsageTypes[:min(len(a.UsageTypes), 5)], ","),
		"amount_usd":         strconv.FormatFloat(a.AmountUSD, 'f', 2, 64),
		"usage_qty":          strconv.FormatFloat(a.UsageQty, 'f', 2, 64),
		"baseline":           baselineText(a),
		"baseline_start":     a.BaselineStart.Format(time.DateOnly),
		"baseline_end":       a.BaselineEnd.Format(time.DateOnly),
		costMetaObservedDate: a.ObservedDate.Format(time.DateOnly),
		"eval_start":         a.EvalStart.Format(time.DateOnly),
		"eval_end":           a.EvalEnd.Format(time.DateOnly),
		"provisional":        strconv.FormatBool(a.Provisional),
		"cost_basis":         "AWS Cost Explorer AmortizedCost, USD, credits, refunds and tax excluded",
	}
	if a.Subject != "" {
		meta["subject"] = a.Subject
	}
	if a.RegionKnown {
		meta["region"] = a.Region
	} else if a.RegionCode != "" {
		meta["region_code"] = a.RegionCode
	}
	addCorrelation(meta, a, gd)

	return finding.Finding{
		ID:           dbutil.DeterministicID(costAnomalySource, a.AccountID, region, a.Family, a.Rule, a.Subject),
		Source:       costAnomalySource,
		Type:         "anomaly",
		Severity:     costAnomalySeverity(a.Rule),
		Title:        costAnomalyTitle(a),
		Description:  costAnomalyDescription(a, meta),
		ResourceType: "aws_account",
		ResourceID:   a.AccountID,
		ResourceName: a.AccountID,
		Region:       a.Region,
		CheckID:      "aws-cost-" + strings.ReplaceAll(a.Rule, "_", "-"),
		Remediation:  costAnomalyRemediation(a),
		DetectedAt:   now,
		Metadata:     meta,
	}
}

func baselineText(a costdata.SecurityAnomaly) string {
	if !a.BaselineKnown {
		return fmt.Sprintf("no baseline: no spend in the %d days before %s", a.BaselineDays, a.EvalStart.Format(time.DateOnly))
	}
	return fmt.Sprintf("$%.2f a day over the %d days before %s", a.BaselineUSD, a.BaselineDays, a.EvalStart.Format(time.DateOnly))
}

// costAnomalySeverity: first appearances of Bedrock or a watched instance
// family, and spend in a region the organization does not use, are high; a
// spike on a known subject and a new large type are medium.
func costAnomalySeverity(rule string) finding.Severity {
	switch rule {
	case costdata.RuleBedrockNoBaseline, costdata.RuleBedrockUnusualRegion, costdata.RuleEC2NewFamily, costdata.RuleEC2UnusualRegion:
		return finding.SeverityHigh
	}
	return finding.SeverityMedium
}

func costAnomalyTitle(a costdata.SecurityAnomaly) string {
	where := a.Region
	if !a.RegionKnown {
		where = "unknown region"
	}
	what := map[string]string{
		costdata.RuleBedrockNoBaseline:    "new Amazon Bedrock spend",
		costdata.RuleBedrockSpike:         "Amazon Bedrock spend spike",
		costdata.RuleBedrockUnusualRegion: "Amazon Bedrock spend in an unused region",
		costdata.RuleEC2Spike:             "EC2 instance spend spike",
		costdata.RuleEC2NewFamily:         "new EC2 instance family " + a.Subject,
		costdata.RuleEC2NewLargeType:      "new large EC2 instance type " + a.Subject,
		costdata.RuleEC2UnusualRegion:     "EC2 instance spend in an unused region",
	}[a.Rule]
	label := "Possible cryptomining"
	if a.Threat == costdata.ThreatLLMjacking {
		label = "Possible LLMjacking"
	}
	return fmt.Sprintf("%s: %s in account %s (%s)", label, what, a.AccountID, where)
}

func costAnomalyDescription(a costdata.SecurityAnomaly, meta map[string]string) string {
	var b strings.Builder
	b.WriteString(a.Reason)
	b.WriteString(". Baseline: ")
	b.WriteString(meta["baseline"])
	b.WriteString(".")
	if a.Provisional {
		b.WriteString(" The observed day is the newest Cost Explorer reported, which AWS may still revise upward.")
	}
	b.WriteString(" This is spend that suggests compromise, not proof of it: confirm who made the calls before acting.")
	if ids := meta[costMetaGuardDuty]; ids != "" {
		b.WriteString(" Related open GuardDuty findings in the same account")
		if a.RegionKnown {
			b.WriteString(" and region")
		}
		b.WriteString(": " + meta[costMetaGuardDutyType] + ".")
	}
	return b.String()
}

func costAnomalyRemediation(a costdata.SecurityAnomaly) string {
	if a.Threat == costdata.ThreatLLMjacking {
		return "In CloudTrail for this account and region, find who called bedrock:InvokeModel, InvokeModelWithResponseStream, Converse or the model-access APIs on the observed dates, and from where. " +
			"If the use is not yours, rotate or disable that principal's credentials, revoke Bedrock model access you do not use, and add an SCP or IAM condition that limits Bedrock to the regions you use."
	}
	return "In CloudTrail for this account and region, find who called RunInstances (and RequestSpotInstances or CreateFleet) for these instance types on the observed dates. " +
		"If the instances are not yours, stop them after preserving evidence, rotate the launching principal's credentials, and check GuardDuty for CryptoCurrency findings on them."
}

// addCorrelation attaches the open GuardDuty findings of the anomaly's
// threat in the same account (and region, when the anomaly's is known) that
// GuardDuty last updated inside the anomaly's window, with any principal they
// name. The window is judged on GuardDuty's own updatedAt: DetectedAt is
// re-stamped on every sync. A finding stored without it (collected before it
// was recorded) is listed apart as window unknown, never as in the window.
func addCorrelation(meta map[string]string, a costdata.SecurityAnomaly, gd relatedGuardDuty) {
	var ids, types, principals, unknownWindow []string
	seenType, seenPrincipal := map[string]bool{}, map[string]bool{}
	for _, f := range gd.findings {
		if guardDutyAccount(f) != a.AccountID {
			continue
		}
		if a.RegionKnown && f.Region != "" && f.Region != a.Region {
			continue
		}
		updated, known := guardDutyUpdated(f)
		if !known {
			unknownWindow = append(unknownWindow, f.ID)
			continue
		}
		if updated.Before(a.BaselineStart) {
			continue
		}
		ids = append(ids, f.ID)
		if !seenType[f.CheckID] {
			seenType[f.CheckID] = true
			types = append(types, f.CheckID)
		}
		if (f.ResourceType == "iam_user" || f.ResourceType == "iam_role") && f.ResourceID != "" && !seenPrincipal[f.ResourceID] {
			seenPrincipal[f.ResourceID] = true
			principals = append(principals, f.ResourceID)
		}
	}
	sort.Strings(ids)
	sort.Strings(types)
	sort.Strings(principals)
	sort.Strings(unknownWindow)
	if len(unknownWindow) > 0 {
		meta[costMetaGuardDutyNoWhen] = strings.Join(unknownWindow[:min(len(unknownWindow), maxRelated)], ",")
	}
	switch {
	case gd.unread != "" && len(ids) == 0:
		meta[costMetaCorrelation] = "unread: " + gd.unread
	case gd.unread != "":
		meta[costMetaCorrelation] = "partial: " + gd.unread
	case len(ids) == 0 && len(unknownWindow) > 0:
		meta[costMetaCorrelation] = "window unknown: open GuardDuty findings of this kind exist in the account but carry no GuardDuty update time, so whether they fall in the window is unknown (" + costMetaGuardDutyNoWhen + ")"
	case len(ids) == 0 && a.RegionKnown:
		meta[costMetaCorrelation] = "none: no open GuardDuty finding of this kind in the account and region"
	case len(ids) == 0:
		meta[costMetaCorrelation] = "none: no open GuardDuty finding of this kind in the account"
	default:
		meta[costMetaCorrelation] = "matched"
	}
	if len(ids) > 0 {
		meta[costMetaGuardDuty] = strings.Join(ids[:min(len(ids), maxRelated)], ",")
		meta[costMetaGuardDutyType] = strings.Join(types, ",")
	}
	if len(principals) > 0 {
		meta[costMetaPrincipal] = strings.Join(principals, ",")
		return
	}
	meta[costMetaPrincipalNote] = principalNotFromCost
}

// guardDutyUpdated is when GuardDuty last updated a finding, and whether that
// is known.
func guardDutyUpdated(f finding.Finding) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, f.Metadata[finding.GuardDutyUpdatedAtKey])
	return t, err == nil
}

// guardDutyAccount is the account a GuardDuty finding belongs to: the one it
// names, else the account in its resource ARN, else unknown (""), which
// matches no anomaly.
func guardDutyAccount(f finding.Finding) string {
	if a := f.Metadata[finding.AWSAccountKey]; a != "" {
		return a
	}
	parts := strings.SplitN(f.ResourceID, ":", 6)
	if len(parts) == 6 && parts[0] == "arn" {
		return parts[4]
	}
	return ""
}
