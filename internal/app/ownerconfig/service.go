package ownerconfig

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// cacheTTL is how long a read configuration serves owner resolution before
// it is read again: a change made on one pod reaches the others within it.
const cacheTTL = 30 * time.Second

// Repo stores the configuration. PGRepo implements it.
type Repo interface {
	Get(ctx context.Context) (Settings, error)
	// Put replaces the configuration and returns the one it replaced, read
	// under the same row lock, and the one stored.
	Put(ctx context.Context, s Settings) (before, saved Settings, err error)
}

// KeySuggester counts the owner-like tag keys resolution does not consult
// (asset.Lister).
type KeySuggester interface {
	OwnerKeySuggestions(ctx context.Context) ([]asset.FacetCount, bool, error)
}

// AuditRecorder writes the audit_events row of a saved change (audit.Service).
type AuditRecorder interface {
	Record(ctx context.Context, action, targetType, targetID string, details map[string]any)
}

// Service reads, validates and saves the owner configuration, and serves it
// to owner resolution through a short cache.
type Service struct {
	repo    Repo
	envKeys []string // OWNER_TAG_KEYS plus the defaults, consulted before the stored keys
	suggest KeySuggester
	audit   AuditRecorder
	now     func() time.Time

	mu       sync.Mutex
	cached   asset.OwnerConfig
	loadedAt time.Time
	loaded   bool
}

// NewService serves the configuration in repo. envKeys is the owner tag key
// list from the environment (asset.OwnerTagKeys of OWNER_TAG_KEYS).
func NewService(repo Repo, envKeys []string) *Service {
	return &Service{repo: repo, envKeys: envKeys, now: time.Now}
}

// WithSuggester enables the owner tag key suggestions.
func (s *Service) WithSuggester(k KeySuggester) *Service { s.suggest = k; return s }

// WithAudit records every saved change in audit_events.
func (s *Service) WithAudit(a AuditRecorder) *Service { s.audit = a; return s }

// EnvTagKeys are the owner tag keys set outside the configuration, consulted
// first.
func (s *Service) EnvTagKeys() []string { return s.envKeys }

// Get reads the saved configuration, uncached.
func (s *Service) Get(ctx context.Context) (Settings, error) {
	st, err := s.repo.Get(ctx)
	if err != nil {
		return Settings{}, fmt.Errorf("Get: %w", err)
	}
	return st, nil
}

// OwnerConfig is the configuration owner resolution consults. A read that
// fails after an earlier one succeeded serves the earlier configuration (it
// is still the operator's last saved word, not a guess); a read that fails
// before any succeeded is an error, never the empty configuration.
func (s *Service) OwnerConfig(ctx context.Context) (asset.OwnerConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded && s.now().Sub(s.loadedAt) < cacheTTL {
		return s.cached, nil
	}
	st, err := s.repo.Get(ctx)
	if err != nil {
		if s.loaded {
			log.FromContext(ctx).Warn().Err(err).Time("read_at", s.loadedAt).
				Msg("owner configuration unreadable; serving the last one read")
			return s.cached, nil
		}
		return asset.OwnerConfig{}, fmt.Errorf("OwnerConfig: %w", err)
	}
	s.cached, s.loadedAt, s.loaded = st.Config(), s.now(), true
	return s.cached, nil
}

// Put validates and saves a configuration, replacing the stored one. Labels
// are trimmed; tag keys are exact, so a padded key is refused.
func (s *Service) Put(ctx context.Context, st Settings) (Settings, error) {
	if _, ok := auth.APIKeyFromContext(ctx); ok {
		return Settings{}, ErrNeedsPerson
	}
	groups := make([]asset.OwnerAliasGroup, len(st.Aliases))
	for i, g := range st.Aliases {
		groups[i] = asset.OwnerAliasGroup{Canonical: strings.TrimSpace(g.Canonical)}
		for _, a := range g.Aliases {
			groups[i].Aliases = append(groups[i].Aliases, strings.TrimSpace(a))
		}
	}
	if err := asset.ValidateOwnerConfig(st.TagKeys, groups); err != nil {
		return Settings{}, fmt.Errorf("Put: %w", err)
	}
	before, saved, err := s.repo.Put(ctx, Settings{TagKeys: st.TagKeys, Aliases: groups, UpdatedBy: actor(ctx)})
	if err != nil {
		return Settings{}, fmt.Errorf("Put: %w", err)
	}
	s.mu.Lock()
	s.cached, s.loadedAt, s.loaded = saved.Config(), s.now(), true
	s.mu.Unlock()
	if s.audit != nil {
		s.audit.Record(ctx, AuditActionUpdate, AuditTarget, "owner_settings", map[string]any{
			"before": auditValue(before), "after": auditValue(saved),
		})
	}
	return saved, nil
}

// auditValue is a configuration as an audit row records it: the tag keys and
// every alias group, never null.
func auditValue(st Settings) map[string]any {
	keys := st.TagKeys
	if keys == nil {
		keys = []string{}
	}
	groups := make([]map[string]any, 0, len(st.Aliases))
	for _, g := range st.Aliases {
		aliases := g.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		groups = append(groups, map[string]any{"canonical": g.Canonical, "aliases": aliases})
	}
	return map[string]any{"tag_keys": keys, "alias_groups": groups}
}

// Suggestions are the owner-like tag keys on live assets that resolution does
// not consult, most used first, and whether the read was cut.
func (s *Service) Suggestions(ctx context.Context) ([]Suggestion, bool, error) {
	if s.suggest == nil {
		return nil, false, fmt.Errorf("Suggestions: %w", ErrUnavailable)
	}
	counts, truncated, err := s.suggest.OwnerKeySuggestions(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("Suggestions: %w", err)
	}
	out := make([]Suggestion, len(counts))
	for i, c := range counts {
		out[i] = Suggestion{Key: c.Value, Assets: c.Count}
	}
	return out, truncated, nil
}

func actor(ctx context.Context) string {
	if u, ok := auth.UserFromContext(ctx); ok {
		if u.Email != "" {
			return u.Email
		}
		return u.ID
	}
	return ""
}
