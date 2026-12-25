package note

import (
	"context"
	"fmt"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// Limits on what an assistant reads beyond one asset's block.
const (
	// MaxSearchResults is how many claims one search lists.
	MaxSearchResults = 20
	// MaxSearchBytes bounds the encoded claims of a search or the ground-rules document.
	MaxSearchBytes = 24000
	// MaxGroundRuleClaims is how many claims the ground-rules document lists.
	MaxGroundRuleClaims = 60
	// MaxSearchTextRunes bounds the text a search matches.
	MaxSearchTextRunes = 200
)

// groundRuleRelations are the relations that say how the estate works and who
// to ask, as opposed to facts about one asset's origin.
var groundRuleRelations = []string{RelationGroundRule, RelationRunbook, RelationTracker, RelationEscalation}

// ClaimFilter selects claims in storage. An empty field matches any.
type ClaimFilter struct {
	Relations    []string
	SubjectKinds []string
	SubjectID    string
	// Text is matched against the claim's value with Postgres full text search.
	Text string
	// Scoped limits the rows to those a caller limited to ScopeAccounts may be
	// told about: the audience holds "*" or one of AudienceAny's accounts, and an
	// account subject is one of ScopeAccounts. An asset claim still needs its
	// asset's account. Applied before the row limit.
	Scoped        bool
	AudienceAny   []string
	ScopeAccounts []string
	// Viewer is the credential whose own proposals may be returned with the
	// declared claims; empty returns no proposal.
	Viewer string
}

// Search is what search_knowledge asks for. An empty field matches any.
type Search struct {
	Relation    string
	SubjectKind string
	SubjectID   string
	Text        string
}

// KnowledgeSource is everything an assistant reads of declared knowledge.
// *Service implements it.
type KnowledgeSource interface {
	KnowledgeReader
	DeclaredFix(ctx context.Context, assetID, accountID string) (Declared, error)
	GroundRules(ctx context.Context) (*Knowledge, error)
	SearchKnowledge(ctx context.Context, q Search) (*Knowledge, error)
}

// AssetAccounts resolves the account of each asset id; an id with no row is left
// out of the result. *asset.Service implements it.
type AssetAccounts interface {
	AccountsByIDs(ctx context.Context, ids []string) (map[string]string, error)
}

// WithAssetAccounts sets the source that places an asset claim in an account for a
// caller limited to some accounts. Without it such a caller sees no asset claims
// in a search.
func (s *Service) WithAssetAccounts(a AssetAccounts) *Service {
	s.accounts = a
	return s
}

// GroundRules returns the ground rules, runbooks, trackers and escalations
// declared on the estate and on accounts, limited to what the caller's
// estatescope may see. The scope is applied on every call. A failed read is an
// error, never an empty document.
func (s *Service) GroundRules(ctx context.Context) (*Knowledge, error) {
	f := ClaimFilter{Relations: groundRuleRelations, SubjectKinds: []string{SubjectEstate, SubjectAccount}}
	k, err := s.knowledgeList(ctx, f, MaxGroundRuleClaims, estateFirst)
	if err != nil {
		return nil, fmt.Errorf("GroundRules: %w", err)
	}
	return k, nil
}

// SearchKnowledge finds claims by relation, subject and text, limited to what the
// caller's estatescope may see: a claim outside it is neither listed nor counted
// nor hinted at, so the answer equals the one for an estate that declares none.
func (s *Service) SearchKnowledge(ctx context.Context, q Search) (*Knowledge, error) {
	f := ClaimFilter{SubjectID: q.SubjectID, Text: q.Text}
	switch {
	case q.Relation != "" && (q.Relation == RelationNote || !ValidRelation(q.Relation)):
		return nil, fmt.Errorf("SearchKnowledge: %w", ErrInvalidRelation)
	case q.SubjectKind != "" && (q.SubjectKind == SubjectFinding || !ValidSubjectKind(q.SubjectKind)):
		return nil, fmt.Errorf("SearchKnowledge: %w", SubjectKindError{Valid: claimSearchSubjectKinds})
	case len(q.SubjectID) > MaxSubjectIDBytes || !validText(q.SubjectID):
		return nil, fmt.Errorf("SearchKnowledge: %w: subject_id", ErrInvalidText)
	case utf8.RuneCountInString(q.Text) > MaxSearchTextRunes || !validText(q.Text):
		return nil, fmt.Errorf("SearchKnowledge: %w: text", ErrInvalidText)
	}
	if q.Relation != "" {
		f.Relations = []string{q.Relation}
	}
	if q.SubjectKind != "" {
		f.SubjectKinds = []string{q.SubjectKind}
	}
	k, err := s.knowledgeList(ctx, f, MaxSearchResults, subjectRank)
	if err != nil {
		return nil, fmt.Errorf("SearchKnowledge: %w", err)
	}
	return k, nil
}

func estateFirst(kind string) int {
	if kind == SubjectEstate {
		return 0
	}
	return 1
}

// knowledgeList reads the claims matching f, keeps those the caller may see and
// labels them. The result is never nil: no visible match is a known, empty list.
func (s *Service) knowledgeList(ctx context.Context, f ClaimFilter, maxClaims int, order func(string) int) (*Knowledge, error) {
	if scope, scoped := estatescope.From(ctx); scoped {
		f.Scoped, f.ScopeAccounts = true, scope.Accounts()
		f.AudienceAny = append([]string{AudienceAll}, scope.Accounts()...)
	}
	f.Viewer = viewerCredential(ctx)
	limit := s.candidateCap()
	found, err := s.repo.SearchClaims(ctx, f, s.now(), limit+1)
	if err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	capped := len(found) > limit
	if capped {
		found = found[:limit]
	}
	visible, err := s.visibleClaims(ctx, found)
	if err != nil {
		return nil, err
	}
	evaluated, err := s.evaluate(ctx, visible)
	if err != nil {
		return nil, err
	}
	k := rankKnowledge(evaluated, maxClaims, MaxSearchBytes, order)
	k.Truncated = k.Truncated || capped
	return k, nil
}

// candidateCap is how many claims one search reads before the caller's own
// filter; the total of unexpired claims is capped at MaxActiveClaims, so the
// default reads them all.
func (s *Service) candidateCap() int {
	if s.maxCandidates > 0 {
		return s.maxCandidates
	}
	return MaxActiveClaims
}

// visibleClaims keeps the claims the caller may read: those its estatescope may
// see, and its own proposals. An asset
// claim is placed in its asset's account by one lookup that a scoped caller
// always makes, with whatever audience-admitted asset ids there are (a sentinel
// when there are none), so neither its cost nor a failure of it depends on which
// claims exist.
func (s *Service) visibleClaims(ctx context.Context, claims []Note) ([]Note, error) {
	scope, scoped := estatescope.From(ctx)
	if !scoped {
		out := make([]Note, 0, len(claims))
		for _, n := range claims {
			if canRead(ctx, n, "") {
				out = append(out, n)
			}
		}
		return out, nil
	}
	var assetIDs []string
	for _, n := range claims {
		if n.SubjectKind == SubjectAsset && (audienceAdmits(n, scope) || n.Status == StatusProposed) {
			assetIDs = append(assetIDs, n.SubjectID)
		}
	}
	if len(assetIDs) == 0 {
		assetIDs = []string{""}
	}
	accounts := map[string]string{}
	if s.accounts != nil {
		var err error
		if accounts, err = s.accounts.AccountsByIDs(ctx, assetIDs); err != nil {
			return nil, fmt.Errorf("asset accounts: %w", err)
		}
	}
	out := make([]Note, 0, len(claims))
	for _, n := range claims {
		if canRead(ctx, n, accounts[n.SubjectID]) {
			out = append(out, n)
		}
	}
	return out, nil
}
