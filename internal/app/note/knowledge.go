package note

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Limits on the knowledge block an assistant receives.
const (
	MaxKnowledgeClaims = 8
	// MaxKnowledgeBytes bounds the encoded claims, so a block cannot crowd out the rest of a context bundle.
	MaxKnowledgeBytes = 6000
)

// WithheldReason is the only thing a caller learns about a visible claim that
// is not listed.
const WithheldReason = "a declared location exists but cannot be verified right now"

// Subject is what a claim is about.
type Subject struct {
	Kind string
	ID   string
}

// Evaluated is a note with how far to rely on it and its latest recheck. Use
// is empty for a plain note.
type Evaluated struct {
	Note
	Use   string
	Check *AnchorCheck
}

// Knowledge is the declared knowledge an assistant is given about one asset:
// the claims on the asset, its account and the estate that the caller may see,
// each with a Use label. Known false means the claims could not be read, never
// that there are none: a block with nothing to say is not built at all.
type Knowledge struct {
	Known  bool            `json:"known"`
	Reason string          `json:"reason,omitempty"`
	Claims []KnowledgeItem `json:"claims,omitempty"`
	// Truncated: more listable claims were left out to keep the block small.
	Truncated bool `json:"truncated,omitempty"`
	// RepoClaimsUnknown: the repos that declare the asset could not be read, so
	// what they declare about themselves is not in the block.
	RepoClaimsUnknown bool `json:"repo_claims_unknown,omitempty"`
	// WithheldKnown: a claim the caller may see exists but cannot be relied on
	// at all right now. Nothing about claims the caller may not see is ever said.
	WithheldKnown  bool   `json:"withheld_known,omitempty"`
	WithheldReason string `json:"withheld_reason,omitempty"`
}

// KnowledgeItem is one claim as an assistant reads it.
type KnowledgeItem struct {
	Relation   string           `json:"relation"`
	Value      json.RawMessage  `json:"value"`
	Use        string           `json:"use"`
	Subject    KnowledgeSubject `json:"subject"`
	DeclaredBy string           `json:"declared_by"`
	DeclaredAt time.Time        `json:"declared_at"`
	VerifyBy   time.Time        `json:"verify_by"`
	Check      *KnowledgeCheck  `json:"check,omitempty"`
	ClaimID    string           `json:"claim_id"`
	// Status is proposed for an agent's proposal no person has accepted (always
	// use lead, read back only by its proposer), confirmed otherwise. ConfirmedBy
	// and ConfirmedAt are the attestation of the person who accepted or declared it.
	Status string `json:"status"`
	// Origin and Anchor are set for a claim read from a repo's context file: where it
	// came from (declared_by names the repo), and the blob SHA of the file it was read from.
	Origin      string     `json:"origin,omitempty"`
	Anchor      string     `json:"anchor,omitempty"`
	ConfirmedBy string     `json:"confirmed_by,omitempty"`
	ConfirmedAt *time.Time `json:"confirmed_at,omitempty"`
	// VerifiedByOutcome is when a finding on the asset was last seen fixed after
	// the claim was attested, while the graph's evidence still agreed with it.
	VerifiedByOutcome *time.Time `json:"verified_by_outcome,omitempty"`
}

// KnowledgeSubject names what a claim is about.
type KnowledgeSubject struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// KnowledgeCheck is the latest recheck of a claim against the graph.
type KnowledgeCheck struct {
	State     string    `json:"state"`
	CheckedAt time.Time `json:"checked_at"`
}

// KnowledgeReader reads the knowledge block for an asset. *Service implements it.
type KnowledgeReader interface {
	KnowledgeFor(ctx context.Context, assetID, accountID string, repos []RepoCandidate) (*Knowledge, error)
}

// BlockFor is what a context bundle holds under "knowledge": nil to leave the
// key out (nothing the caller may see), the block, or a known=false block when
// there is no reader or the read failed. A failed read is never an empty block.
func BlockFor(ctx context.Context, r KnowledgeReader, assetID, accountID string, repos []RepoCandidate) *Knowledge {
	if r == nil {
		return UnknownKnowledge("no declared-knowledge source is configured")
	}
	k, err := r.KnowledgeFor(ctx, assetID, accountID, repos)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("note: declared knowledge read failed; knowledge known=false")
		return UnknownKnowledge("the declared knowledge could not be read")
	}
	return k
}

// ReposUnread marks a block, or builds one when there is none, as lacking the
// claims of the repos that declare the asset because they could not be read.
func ReposUnread(k *Knowledge) *Knowledge {
	if k == nil {
		k = &Knowledge{Known: true}
	}
	k.RepoClaimsUnknown = true
	return k
}

// UnknownKnowledge is the block for a failed claims read.
func UnknownKnowledge(reason string) *Knowledge { return &Knowledge{Known: false, Reason: reason} }

// KnowledgeFor returns the knowledge block for an asset in accountID, limited
// to what the caller's estatescope (if any) may see. repos are the repos the
// asset's fix_location names as candidates: what each declares about itself is
// part of the block. It returns nil, nil when there is nothing to say, so the
// caller leaves the key out. An error means the claims could not be read.
func (s *Service) KnowledgeFor(ctx context.Context, assetID, accountID string, repos []RepoCandidate) (*Knowledge, error) {
	subjects := []Subject{{SubjectAsset, assetID}, {SubjectEstate, EstateSubjectID}}
	if accountID != "" {
		subjects = append(subjects, Subject{SubjectAccount, accountID})
	}
	strongest := map[string]bool{}
	for _, r := range repos {
		key := repoKey(r.Name)
		if !validRepoName(key) {
			continue
		}
		strongest[key] = strongest[key] || r.Strongest
		if !slices.Contains(subjects, Subject{SubjectRepo, key}) {
			subjects = append(subjects, Subject{SubjectRepo, key})
		}
	}
	claims, err := s.repo.ListClaims(ctx, subjects, s.now(), viewerCredential(ctx))
	if err != nil {
		return nil, fmt.Errorf("KnowledgeFor: %w", err)
	}
	visible := visibleIn(ctx, claims, accountID)
	if len(visible) == 0 {
		return nil, nil
	}
	evaluated, err := s.evaluate(ctx, visible)
	if err != nil {
		return nil, fmt.Errorf("KnowledgeFor: %w", err)
	}
	return buildKnowledge(demoteWeakRepos(evaluated, strongest)), nil
}

// RepoCandidate is a repo the asset's fix_location names. Strongest is true for the
// candidates in its top confidence tier.
type RepoCandidate struct {
	Name      string
	Strongest bool
}

// demoteWeakRepos serves what a repo's file says about itself as an answer only when
// the repo is a strongest candidate for the asset, or an accepted or observed
// deploys_from claim on the asset's account names it. A weaker candidate (a shared module,
// say) says nothing the asset can rely on: its claims are leads. strongest is keyed by repoKey.
func demoteWeakRepos(claims []Evaluated, strongest map[string]bool) []Evaluated {
	backed := map[string]bool{}
	for _, c := range claims {
		if repo, _, ok := c.DeclaredRepo(); ok && c.SubjectKind == SubjectAccount && c.Relation == RelationDeploysFrom && c.Use == UseAnswer {
			backed[repoKey(repo)] = true
		}
	}
	for i, c := range claims {
		if c.SubjectKind == SubjectRepo && c.Origin != "" && (c.Use == UseAnswer || c.Use == UseVerifyFirst) &&
			!strongest[c.SubjectID] && !backed[c.SubjectID] {
			claims[i].Use = UseLead
		}
	}
	return claims
}

// visibleIn keeps the claims the caller may read, for subjects in one asset's
// account: those its estatescope may see, and its own proposals.
func visibleIn(ctx context.Context, claims []Note, accountID string) []Note {
	visible := claims[:0:0]
	for _, c := range claims {
		if canRead(ctx, c, accountID) {
			visible = append(visible, c)
		}
	}
	return visible
}

// Declared is the repo and the team a person declared for an asset: the
// most specific claim the caller may see and that can be relied on at all,
// whatever its use says. Nil is no such claim.
type Declared struct {
	Repo *KnowledgeItem
	Team *KnowledgeItem
}

// DeclaredFix returns the deploys_from and accountable_team claims for an asset
// in accountID that the caller may see. An asset's own claim wins over its
// account's, and within one subject the better use wins. A claim that cannot be
// relied on at all (withheld) is left out. An error means the claims could not be
// read, never that none are declared.
func (s *Service) DeclaredFix(ctx context.Context, assetID, accountID string) (Declared, error) {
	subjects := []Subject{{SubjectAsset, assetID}}
	if accountID != "" {
		subjects = append(subjects, Subject{SubjectAccount, accountID})
	}
	claims, err := s.repo.ListClaims(ctx, subjects, s.now(), viewerCredential(ctx))
	if err != nil {
		return Declared{}, fmt.Errorf("DeclaredFix: %w", err)
	}
	evaluated, err := s.evaluate(ctx, visibleIn(ctx, claims, accountID))
	if err != nil {
		return Declared{}, fmt.Errorf("DeclaredFix: %w", err)
	}
	return Declared{
		Repo: mostSpecific(evaluated, RelationDeploysFrom),
		Team: mostSpecific(evaluated, RelationAccountableTeam),
	}, nil
}

// mostSpecific picks the claim of a relation with the best use, then on the
// narrowest subject; the first of equals (newest) wins.
func mostSpecific(claims []Evaluated, relation string) *KnowledgeItem {
	var best *Evaluated
	for i, c := range claims {
		if c.Relation != relation || c.Use == UseWithheld {
			continue
		}
		// How far to rely on it comes first: an agent's own lead on an asset must
		// not hide an attested answer on its account.
		if best == nil || useRank(c.Use) < useRank(best.Use) ||
			(c.Use == best.Use && subjectRank(c.SubjectKind) < subjectRank(best.SubjectKind)) {
			best = &claims[i]
		}
	}
	if best == nil {
		return nil
	}
	item := knowledgeItem(*best)
	return &item
}

// buildKnowledge ranks the visible claims of one asset's block, drops the
// withheld ones (saying only that some were), and caps what is left. It is nil
// when there is nothing to show.
func buildKnowledge(claims []Evaluated) *Knowledge {
	k := rankKnowledge(claims, MaxKnowledgeClaims, MaxKnowledgeBytes, subjectRank)
	if len(k.Claims) == 0 && !k.Truncated && !k.WithheldKnown {
		return nil
	}
	return k
}

// rankKnowledge orders claims by use, then by subject order, lists the ones not
// withheld up to maxClaims and maxBytes, and says only that some were withheld.
func rankKnowledge(claims []Evaluated, maxClaims, maxBytes int, subjectOrder func(kind string) int) *Knowledge {
	k := &Knowledge{Known: true}
	var listed []Evaluated
	for _, c := range claims {
		if c.Use == UseWithheld {
			k.WithheldKnown, k.WithheldReason = true, WithheldReason
			continue
		}
		listed = append(listed, c)
	}
	sort.SliceStable(listed, func(i, j int) bool {
		if ri, rj := useRank(listed[i].Use), useRank(listed[j].Use); ri != rj {
			return ri < rj
		}
		return subjectOrder(listed[i].SubjectKind) < subjectOrder(listed[j].SubjectKind)
	})
	size := 0
	for _, c := range listed {
		item := knowledgeItem(c)
		b, err := json.Marshal(item)
		if err != nil || len(k.Claims) == maxClaims || size+len(b) > maxBytes {
			k.Truncated = true
			break
		}
		size += len(b)
		k.Claims = append(k.Claims, item)
	}
	return k
}

func knowledgeItem(c Evaluated) KnowledgeItem {
	item := KnowledgeItem{
		Relation: c.Relation, Value: c.Value, Use: c.Use,
		Subject:    KnowledgeSubject{Kind: c.SubjectKind, ID: c.SubjectID},
		DeclaredBy: c.Author, DeclaredAt: c.CreatedAt, VerifyBy: c.VerifyBy, ClaimID: c.ID,
	}
	item.Status, item.ConfirmedBy = c.Status, c.ConfirmedBy
	if c.Origin != "" {
		item.Origin, item.Anchor = c.Origin, c.Anchor
	}
	if !c.ConfirmedAt.IsZero() {
		at := c.ConfirmedAt
		item.ConfirmedAt = &at
	}
	if !c.VerifiedByOutcomeAt.IsZero() {
		at := c.VerifiedByOutcomeAt
		item.VerifiedByOutcome = &at
	}
	if c.Check != nil {
		item.Check = &KnowledgeCheck{State: c.Check.State, CheckedAt: c.Check.CheckedAt}
	}
	return item
}

func useRank(use string) int {
	switch use {
	case UseAnswer:
		return 0
	case UseVerifyFirst:
		return 1
	}
	return 2
}

// subjectRank orders an asset's own claims before those of the repos that
// declare it, those before its account's, and those before the estate's.
func subjectRank(kind string) int {
	switch kind {
	case SubjectAsset:
		return 0
	case SubjectRepo:
		return 1
	case SubjectAccount:
		return 2
	}
	return 3
}
