package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Suggestion limits.
const (
	// MaxSuggestionExceptions bounds the example resources that disagree with a suggested value.
	MaxSuggestionExceptions = 5
	// DefaultSuggestionAccounts and MaxSuggestionAccounts bound the accounts one call reads.
	DefaultSuggestionAccounts = 20
	MaxSuggestionAccounts     = 50
)

// ErrSuggestionsUnavailable: no source of account attribution is configured.
var ErrSuggestionsUnavailable = errors.New("note: suggestions are not available")

// AttributionSource reads how accounts' IaC-attributed resources split across
// repos and teams. *asset.Service implements it.
type AttributionSource interface {
	AttributedAccounts(ctx context.Context, after string, minResources, limit int) ([]string, error)
	// AccountAttributions reads the current rollup of each account; an account with
	// none is absent from the result.
	AccountAttributions(ctx context.Context, accounts []string) (map[string]asset.AccountAttribution, error)
}

// WithAttribution sets the source Suggestions reads.
func (s *Service) WithAttribution(a AttributionSource) *Service {
	s.attribution = a
	return s
}

// Suggestion is a claim a person could declare because the account's own IaC
// already says it: one repo or team holds at least AccountSuggestShare of the
// account's IaC-attributed resources.
type Suggestion struct {
	Account  string
	Relation string
	// Value is the canonical value to declare.
	Value json.RawMessage
	// Matching of Total attributed resources hold the value.
	Matching int
	Total    int
	// Exceptions are a few resources attributed to something else.
	Exceptions []SuggestionException
}

// Coverage reads "412 of 470 resources".
func (s Suggestion) Coverage() string { return fmt.Sprintf("%d of %d resources", s.Matching, s.Total) }

// SuggestionException is a resource the suggested value does not describe.
type SuggestionException struct {
	AssetID string
	Repo    string
	Team    string
}

// SuggestionPage is one call's suggestions. Next is the cursor of the following
// page, empty on the last. Unread lists accounts whose attribution could not be
// read: their absence from Items says nothing about them.
type SuggestionPage struct {
	Items  []Suggestion
	Next   string
	Unread []string
}

// Suggestions reads up to limit accounts after the cursor (an account id, empty
// for the first page) that have enough IaC-attributed resources, and proposes
// deploys_from and accountable_team claims where one repo or team clearly
// dominates and no claim with that value exists yet. It is deterministic and
// reads only defined_in edges from the IaC correlators, never tags.
func (s *Service) Suggestions(ctx context.Context, after string, limit int) (SuggestionPage, error) {
	switch {
	case s.attribution == nil:
		return SuggestionPage{}, ErrSuggestionsUnavailable
	case limit < 1 || limit > MaxSuggestionAccounts:
		return SuggestionPage{}, fmt.Errorf("Suggestions: %w", ErrInvalidLimit)
	case after != "" && !accountPattern.MatchString(after):
		return SuggestionPage{}, fmt.Errorf("Suggestions: %w", ErrInvalidCursor)
	}
	accounts, err := s.attribution.AttributedAccounts(ctx, after, AccountSuggestMinResources, limit+1)
	if err != nil {
		return SuggestionPage{}, fmt.Errorf("Suggestions: %w", err)
	}
	var page SuggestionPage
	if len(accounts) > limit {
		accounts = accounts[:limit]
		page.Next = accounts[limit-1]
	}
	if len(accounts) == 0 {
		return page, nil
	}
	if page.Items, page.Unread, err = s.suggestionsFor(ctx, accounts); err != nil {
		return SuggestionPage{}, fmt.Errorf("Suggestions: %w", err)
	}
	return page, nil
}

// suggestionsFor proposes claims for the accounts, and lists those whose
// attribution could not be read.
func (s *Service) suggestionsFor(ctx context.Context, accounts []string) ([]Suggestion, []string, error) {
	if s.attribution == nil {
		return nil, nil, ErrSuggestionsUnavailable
	}
	subjects := make([]Subject, len(accounts))
	for i, a := range accounts {
		subjects[i] = Subject{SubjectAccount, a}
	}
	claims, err := s.repo.ListClaims(ctx, subjects, s.now(), "")
	if err != nil {
		return nil, nil, fmt.Errorf("claims: %w", err)
	}
	now := s.now()
	attributions, err := s.attribution.AccountAttributions(ctx, accounts)
	if err != nil {
		return nil, nil, fmt.Errorf("attributions: %w", err)
	}
	var items []Suggestion
	var unread []string
	for _, account := range accounts {
		att, ok := attributions[account]
		if !ok {
			unread = append(unread, account)
			continue
		}
		if att.Truncated || att.NewestSeen.IsZero() || now.Sub(att.NewestSeen) > graphschema.EdgeFreshnessWindow {
			unread = append(unread, account)
			continue
		}
		items = append(items, suggest(account, att, claims)...)
	}
	return items, unread, nil
}

// suggest proposes claims for one account, leaving out any value an existing
// claim on the account already declares.
func suggest(account string, att asset.AccountAttribution, claims []Note) []Suggestion {
	var out []Suggestion
	attributed := repoTally(att.Groups).total
	if top, total, ok := dominant(repoTally(att.Groups), attributed); ok {
		name := strings.TrimSuffix(strings.TrimPrefix(top.value, "github.com/"), ".git")
		declared := hasClaim(claims, account, RelationDeploysFrom, func(n Note) bool {
			repo, _, ok := n.DeclaredRepo()
			return ok && SameRepo(repo, name)
		})
		exceptions := exceptionsOf(att.Groups, func(g asset.AttributionGroup) bool { return !SameRepo(g.Repo, name) })
		if value, err := suggestedValue(RelationDeploysFrom, repoValue{Repo: name}); err == nil && !declared {
			out = append(out, Suggestion{Account: account, Relation: RelationDeploysFrom, Value: value, Matching: top.n, Total: total, Exceptions: exceptions})
		}
	}
	if top, total, ok := dominant(teamTally(att.Groups), attributed); ok {
		declared := hasClaim(claims, account, RelationAccountableTeam, func(n Note) bool {
			teams := n.DeclaredTeams()
			return len(teams) == 1 && asset.NormalizeOwner(teams[0]) == top.value
		})
		exceptions := exceptionsOf(att.Groups, func(g asset.AttributionGroup) bool { return g.Team != "" && g.Team != top.value })
		if value, err := suggestedValue(RelationAccountableTeam, teamValue{Team: top.value}); err == nil && !declared {
			out = append(out, Suggestion{Account: account, Relation: RelationAccountableTeam, Value: value, Matching: top.n, Total: total, Exceptions: exceptions})
		}
	}
	return out
}

// dominant is the leading entry of a tally when the account has enough attributed
// resources to show a pattern and the entry holds at least AccountSuggestShare of
// all of them, whether or not the tally could place every one (a team can be read
// for fewer resources than a repo can).
func dominant(t *tally, attributed int) (top share, total int, ok bool) {
	ranked := t.ranked()
	if len(ranked) == 0 || attributed < AccountSuggestMinResources {
		return share{}, 0, false
	}
	return ranked[0], attributed, float64(ranked[0].n)/float64(attributed) >= AccountSuggestShare
}

// suggestedValue is the canonical form of a value, or an error when the claim
// rules would refuse it (a repo id that is not owner/name, an over-long team).
func suggestedValue(relation string, v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("suggestedValue: %w", err)
	}
	return canonicalValue(relation, raw)
}

// hasClaim reports whether an account already has a claim of the relation that matches.
func hasClaim(claims []Note, account, relation string, matches func(Note) bool) bool {
	for _, n := range claims {
		if n.SubjectKind == SubjectAccount && n.SubjectID == account && n.Relation == relation && matches(n) {
			return true
		}
	}
	return false
}

// exceptionsOf lists up to MaxSuggestionExceptions example resources from the
// groups that differ, largest group first.
func exceptionsOf(groups []asset.AttributionGroup, differs func(asset.AttributionGroup) bool) []SuggestionException {
	var out []SuggestionException
	for _, g := range groups {
		if !differs(g) {
			continue
		}
		for _, id := range g.Samples {
			if len(out) == MaxSuggestionExceptions {
				return out
			}
			out = append(out, SuggestionException{AssetID: id, Repo: g.Repo, Team: g.Team})
		}
	}
	return out
}
