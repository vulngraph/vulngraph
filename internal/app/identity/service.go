package identity

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// cacheTTL is how long a census is reused. The census is a whole-population
// scan and the underlying data only moves when a collector sweep lands, so
// serving every dashboard load from ClickHouse would burn a FINAL scan per page
// view for a number that changes a few times an hour.
const cacheTTL = 5 * time.Minute

// Service computes the identity census.
type Service struct {
	repo     Repo
	accounts AWSAccountReader
	// samlDirectories is the configured SAML provider → directory mapping.
	samlDirectories map[string]string
	// now is injectable so tests get a fixed staleness clock.
	now func() time.Time

	mu     sync.Mutex
	cached *Census
	at     time.Time
}

type AWSAccountReader interface {
	AccountsByConnector(context.Context) (map[string]string, error)
}

func (s *Service) WithAWSAccounts(accounts AWSAccountReader) *Service {
	s.accounts = accounts
	return s
}

func NewService(repo Repo) *Service {
	return &Service{repo: repo, now: time.Now}
}

// WithSAMLDirectories sets the SAML provider → directory mapping
// (ParseSAMLDirectories). Without it no SAML provider's people are named.
func (s *Service) WithSAMLDirectories(m map[string]string) *Service {
	s.samlDirectories = m
	return s
}

// Census returns the identity census, recomputing it when the cached one is
// older than cacheTTL.
func (s *Service) Census(ctx context.Context) (Census, error) {
	now := s.now()

	s.mu.Lock()
	if s.cached != nil && now.Sub(s.at) < cacheTTL {
		c := *s.cached
		s.mu.Unlock()
		return c, nil
	}
	s.mu.Unlock()

	in, err := s.repo.censusInput(ctx, now)
	if err != nil {
		return Census{}, fmt.Errorf("Census: %w", err)
	}
	unknownAccounts := 0
	if s.accounts != nil {
		accounts, err := s.accounts.AccountsByConnector(ctx)
		if err != nil {
			return Census{}, fmt.Errorf("Census: AWS accounts: %w", err)
		}
		if in.AccountSweeps == nil {
			in.AccountSweeps = map[string]time.Time{}
		}
		for _, account := range accounts {
			if account == "" {
				unknownAccounts++
				continue
			}
			if prev, ok := in.AccountSweeps[account]; !ok || IsStale(prev, now) {
				in.AccountSweeps[account] = now
			}
		}
	}
	in.SAMLDirectories = s.samlDirectories
	c := buildCensus(in, now)
	if unknownAccounts > 0 {
		c.Roles.RolesKnown = false
		if c.Roles.RolesUnknownReason != "" {
			c.Roles.RolesUnknownReason += "; "
		}
		c.Roles.RolesUnknownReason += fmt.Sprintf("%d enabled AWS connector(s) have an unknown account ID, so their role coverage is unknown and counts are a lower bound", unknownAccounts)
	}

	s.mu.Lock()
	s.cached, s.at = &c, now
	s.mu.Unlock()
	return c, nil
}
