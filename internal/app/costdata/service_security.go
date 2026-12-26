package costdata

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"

	collectaws "github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// UsageRepo is the storage the security spend rules need beside Repo.
type UsageRepo interface {
	SaveUsageSnapshots(ctx context.Context, snaps []UsageSnapshot) error
	PruneUsageSnapshots(ctx context.Context, connectorID string, days int) error
	SaveUsageStatus(ctx context.Context, st UsageStatus) error
	ListUsageStatuses(ctx context.Context) ([]UsageStatus, error)
	ListUsageWindow(ctx context.Context) ([]UsageSnapshot, error)
	AccountFirstSeen(ctx context.Context) (map[string]time.Time, error)
	UsageTypesSeen(ctx context.Context) ([]UsageTypeSeen, error)
}

type usageFetcher func(ctx context.Context, cfg awssdk.Config, start, end time.Time, bedrockServices []string) ([]collectaws.UsageEntry, error)

// usageWindowDays is the days each usage query covers, the same 30 as the
// service query.
const usageWindowDays = 30

// ErrSecurityUnavailable is returned when the security spend rules are not
// wired. An empty report would read as "no suspicious spend".
var ErrSecurityUnavailable = errors.New("costdata: security spend rules are not wired")

// WithSecurityUsage switches on the security usage query in Collect and the
// rules behind SecurityAnomalies, with these thresholds.
func (s *Service) WithSecurityUsage(repo UsageRepo, th SecurityThresholds) *Service {
	s.usage, s.security = repo, th
	return s
}

// bedrockServices returns the Bedrock SERVICE values in a service query's
// answer: Amazon Bedrock itself and the Marketplace-billed models ("Claude
// 3.5 Sonnet (Amazon Bedrock Edition)").
func bedrockServices(entries []collectaws.CostEntry) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		if strings.Contains(e.Service, "Bedrock") && !seen[e.Service] {
			seen[e.Service] = true
			out = append(out, e.Service)
		}
	}
	return out
}

// collectUsage runs the security usage query after a stored service query
// and records its outcome apart, so a failure here leaves the service data
// standing and makes the rules read this connector as unknown. It returns the
// outcome, "" when the rules are off or the call was cancelled (nothing is
// then recorded). The raw error goes to the worker log only: it names role
// ARNs and account ids.
func (s *Service) collectUsage(ctx context.Context, connectorID, accountID string, awsCfg awssdk.Config, entries []collectaws.CostEntry) string {
	if s.usage == nil {
		return ""
	}
	now := s.now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	st := UsageStatus{ConnectorID: connectorID, AttemptAt: now}
	start, end := today.AddDate(0, 0, -usageWindowDays), today.AddDate(0, 0, -1)

	logger := log.FromContext(ctx).With().Str("connector_id", connectorID).Logger()
	got, err := s.fetchUsage(ctx, awsCfg, start, end, bedrockServices(entries))
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ""
		}
		st.Outcome = ClassifyCollectError(err)
		if errors.Is(err, collectaws.ErrUsagePageCap) {
			st.Outcome = OutcomeTruncated
		}
		logger.Warn().Err(err).Str("outcome", st.Outcome).Msg("cost collect: security usage query failed; the security spend rules read this connector as unknown")
		s.saveUsageStatus(ctx, st)
		return st.Outcome
	}

	snaps := make([]UsageSnapshot, 0, len(got))
	for _, e := range got {
		acct := e.AccountID
		if acct == "" {
			acct = accountID
		}
		snaps = append(snaps, UsageSnapshot{
			ConnectorID: connectorID, AccountID: acct, Family: e.Family, UsageType: e.UsageType,
			CostUSD: e.CostUSD, UsageQty: e.UsageQty, PeriodDate: e.Date,
		})
	}
	if err := s.usage.SaveUsageSnapshots(ctx, snaps); err != nil {
		st.Outcome = OutcomeStoreError
		logger.Error().Err(err).Msg("cost collect: security usage could not be stored")
		s.saveUsageStatus(ctx, st)
		return st.Outcome
	}
	if err := s.usage.PruneUsageSnapshots(ctx, connectorID, SnapshotRetentionDays); err != nil {
		st.Outcome = OutcomeStoreError
		logger.Error().Err(err).Msg("cost collect: security usage retention failed")
		s.saveUsageStatus(ctx, st)
		return st.Outcome
	}
	st.Outcome, st.WindowStart, st.WindowEnd = OutcomeOK, start, end
	if len(snaps) == 0 {
		st.Outcome = OutcomeEmpty
	}
	s.saveUsageStatus(ctx, st)
	return st.Outcome
}

// saveUsageStatus records a usage outcome on a context detached from the
// caller's cancellation, like saveStatus. A failed write is logged: the stored
// status then still shows the previous attempt.
func (s *Service) saveUsageStatus(ctx context.Context, st UsageStatus) {
	wctx, cancel := detachedWrite(ctx)
	defer cancel()
	if err := s.usage.SaveUsageStatus(wctx, st); err != nil {
		log.FromContext(ctx).Error().Err(err).Str("connector_id", st.ConnectorID).
			Msg("cost collect: security usage status could not be recorded")
	}
}

// SecurityAnomalies runs the security spend rules over what is stored: the
// same answer for the worker, which turns it into findings, and for serve,
// which shows its status.
func (s *Service) SecurityAnomalies(ctx context.Context) (SecurityReport, error) {
	if s.usage == nil {
		return SecurityReport{}, ErrSecurityUnavailable
	}
	connectors, err := s.repo.AWSConnectors(ctx)
	if err != nil {
		return SecurityReport{}, fmt.Errorf("SecurityAnomalies: %w", err)
	}
	attempts, err := s.repo.ListStatuses(ctx)
	if err != nil {
		return SecurityReport{}, fmt.Errorf("SecurityAnomalies: %w", err)
	}
	run, err := s.repo.LoadRun(ctx)
	if err != nil {
		return SecurityReport{}, fmt.Errorf("SecurityAnomalies: %w", err)
	}
	usage, err := s.usage.ListUsageStatuses(ctx)
	if err != nil {
		return SecurityReport{}, fmt.Errorf("SecurityAnomalies: %w", err)
	}
	rows, err := s.usage.ListUsageWindow(ctx)
	if err != nil {
		return SecurityReport{}, fmt.Errorf("SecurityAnomalies: %w", err)
	}
	first, err := s.usage.AccountFirstSeen(ctx)
	if err != nil {
		return SecurityReport{}, fmt.Errorf("SecurityAnomalies: %w", err)
	}
	seen, err := s.usage.UsageTypesSeen(ctx)
	if err != nil {
		return SecurityReport{}, fmt.Errorf("SecurityAnomalies: %w", err)
	}
	in := SecurityInput{
		Now: s.now(), Run: run, Connectors: connectors, Rows: rows, FirstSeen: first, Seen: seen,
		Collect: map[string]CollectStatus{}, Usage: map[string]UsageStatus{},
	}
	for _, st := range attempts {
		in.Collect[st.ConnectorID] = st
	}
	for _, st := range usage {
		in.Usage[st.ConnectorID] = st
	}
	return DetectSecurityAnomalies(in, s.security), nil
}
