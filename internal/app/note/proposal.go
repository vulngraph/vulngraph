package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// Evidence kinds a proposal may cite. An asset or a finding must resolve for the
// caller; a run is a free-form id of the investigation that led to the proposal.
const (
	EvidenceAsset   = "asset"
	EvidenceFinding = "finding"
	EvidenceRun     = "run"
)

// Limits on a proposal.
const (
	MaxEvidence          = 5
	MaxRunIDRunes        = 128
	MaxProposalNoteRunes = 500
	// MaxCitations bounds the credentials recorded as having proposed a claim again.
	MaxCitations = 10
	// MaxProposalRows bounds the proposals one review listing returns.
	MaxProposalRows = 100
)

// ProposalStored is what a proposer is told, whatever became of its proposal.
const ProposalStored = "stored, pending review by a person; until then it is a lead, visible only to the credential that proposed it"

// Evidence is one thing a proposal cites.
type Evidence struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Proposer is the credential an agent proposed with. UserID is the person who
// owns it: that person may not accept what their own credential proposed.
type Proposer struct {
	CredentialID   string
	CredentialName string
	UserID         string
}

// Proposal is an agent's suggestion of a claim. The author is the owner of the
// credential, as add_note records it.
type Proposal struct {
	Relation    string
	SubjectKind string
	SubjectID   string
	Value       json.RawMessage
	Evidence    []Evidence
	Note        string
	Author      string
}

// Receipt is all a proposer learns: the id of its own proposal, or of the visible
// claim that already says the same.
type Receipt struct {
	ID string
}

var (
	// ErrUnresolved: the subject or an evidence reference is not among what the
	// caller may see. An id that does not exist and one that is hidden from the
	// caller are refused with this same error, so a proposal cannot probe.
	ErrUnresolved = errors.New("note: the subject or an evidence reference was not found among what this credential may see")
	// ErrNoEvidence: a proposal cites no asset or finding.
	ErrNoEvidence = errors.New("note: a proposal must cite at least one asset or finding as evidence")
	// ErrProposalNeedsCredential: proposals come from an API key or agent token.
	ErrProposalNeedsCredential = errors.New("note: a proposal must be made with an API key or agent token")
	// ErrTooManyProposals: the review queue has no room, per subject, per credential or in all.
	ErrTooManyProposals = errors.New("note: the review queue has no room for this proposal right now")
	// ErrOwnProposal: a person cannot accept a proposal their own credential made.
	ErrOwnProposal = errors.New("note: the owner of the proposing credential cannot accept its proposal; another admin must")
	// ErrReviewerUnidentified: the reviewer, or the owner of the proposing credential, cannot be identified, so acceptance is refused.
	ErrReviewerUnidentified = errors.New("note: a proposal can only be accepted by an identified person other than the proposer's owner")
	// ErrIfHashRequired: accepting a claim names the content hash that was reviewed.
	ErrIfHashRequired = errors.New("note: if_hash is required to accept a claim")
	// ErrHashMismatch: the claim is not the one that was reviewed.
	ErrHashMismatch = errors.New("note: the claim is not the one that was reviewed; reload it and review it again")
)

// EvidenceSource resolves the references a proposal cites, for the caller's
// own scope: found is false for a row that does not exist. *EvidenceReader
// implements it.
type EvidenceSource interface {
	// AssetAccount returns the account of an inventoried asset.
	AssetAccount(ctx context.Context, id string) (account string, found bool, err error)
	// FindingResource returns the resource a finding is on.
	FindingResource(ctx context.Context, id string) (resource string, found bool, err error)
}

// EvidenceReader reads evidence through the asset and finding services.
type EvidenceReader struct {
	assets interface {
		GetInventory(ctx context.Context, id string) (asset.Asset, error)
	}
	findings interface {
		Get(ctx context.Context, id string) (finding.Finding, error)
	}
}

// NewEvidenceReader builds an EvidenceSource from *asset.Service and *finding.Service.
func NewEvidenceReader(assets interface {
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
}, findings interface {
	Get(ctx context.Context, id string) (finding.Finding, error)
}) *EvidenceReader {
	return &EvidenceReader{assets: assets, findings: findings}
}

func (r *EvidenceReader) AssetAccount(ctx context.Context, id string) (string, bool, error) {
	a, err := r.assets.GetInventory(ctx, id)
	if errors.Is(err, asset.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("AssetAccount: %w", err)
	}
	return a.AccountID, true, nil
}

func (r *EvidenceReader) FindingResource(ctx context.Context, id string) (string, bool, error) {
	f, err := r.findings.Get(ctx, id)
	if errors.Is(err, finding.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("FindingResource: %w", err)
	}
	return f.ResourceID, true, nil
}

// WithEvidence sets the source proposals are validated against. Without it a
// proposal is refused: nothing could be shown to resolve.
func (s *Service) WithEvidence(e EvidenceSource) *Service {
	s.evidence = e
	return s
}

// credentialOf returns the machine credential the request authenticated with.
func credentialOf(ctx context.Context) (auth.APIKeyRecord, bool) { return auth.APIKeyFromContext(ctx) }

// viewerCredential is the principal that may read its own proposals: the same
// one whatever token of an identity or grant is presented. Empty for a session,
// which reads none.
func viewerCredential(ctx context.Context) string {
	k, ok := credentialOf(ctx)
	if !ok {
		return ""
	}
	return k.Principal()
}

// ownProposal reports whether the request's credential made the proposal.
func ownProposal(ctx context.Context, n Note) bool {
	id := viewerCredential(ctx)
	return id != "" && n.Proposer.CredentialID == id
}

// canRead reports whether the caller may be given the claim at all. An agent's
// proposal is read only by the credential that made it, and only while its
// subject is in that credential's scope; any other claim, a lead read from a
// repo's file included, follows Visible. account is the account of an asset subject.
func canRead(ctx context.Context, n Note, account string) bool {
	scope, scoped := estatescope.From(ctx)
	if n.Status == StatusProposed && n.Origin == "" {
		return ownProposal(ctx, n) && (!scoped || subjectInScope(n, scope, account))
	}
	return Visible(n, scope, scoped, account)
}

// normalizeEvidence checks the shape of the cited references and drops repeats.
func normalizeEvidence(in []Evidence) ([]Evidence, error) {
	if len(in) == 0 || len(in) > MaxEvidence {
		return nil, claimErr("evidence must list 1 to %d references", MaxEvidence)
	}
	out := make([]Evidence, 0, len(in))
	for _, e := range in {
		e.Kind, e.ID = strings.TrimSpace(e.Kind), strings.TrimSpace(e.ID)
		switch {
		case e.Kind != EvidenceAsset && e.Kind != EvidenceFinding && e.Kind != EvidenceRun:
			return nil, claimErr("evidence kind must be asset, finding or run")
		case e.Kind == EvidenceRun && utf8.RuneCountInString(e.ID) > MaxRunIDRunes:
			return nil, claimErr("a run id may be at most %d characters", MaxRunIDRunes)
		case e.ID == "", len(e.ID) > MaxSubjectIDBytes:
			return nil, claimErr("an evidence id is required and at most %d bytes", MaxSubjectIDBytes)
		case !validText(e.ID) || strings.IndexFunc(e.ID, isHidden) >= 0:
			return nil, claimErr("an evidence id must not contain control or invisible formatting characters")
		}
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	if !slices.ContainsFunc(out, func(e Evidence) bool { return e.Kind != EvidenceRun }) {
		return nil, ErrNoEvidence
	}
	return out, nil
}

// normalizeProposalNote checks the proposer's optional remark for the reviewer.
func normalizeProposalNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	switch {
	case utf8.RuneCountInString(note) > MaxProposalNoteRunes:
		return "", claimErr("note may be at most %d characters", MaxProposalNoteRunes)
	case !validText(note) || strings.IndexFunc(note, func(r rune) bool { return r != '\n' && isHidden(r) }) >= 0:
		return "", claimErr("note must not contain control or invisible formatting characters")
	}
	return note, nil
}

// Propose stores an agent's proposed claim for a person to review, or, when a
// claim the caller may see already says the same, records the caller as citing
// it. The caller is told the same thing either way and learns nothing about
// claims it may not see: a subject or evidence it cannot see is refused like one
// that does not exist, and a proposal that contradicts a hidden claim reads like
// any other. The proposal is a lead, read back only by the credential that made it.
func (s *Service) Propose(ctx context.Context, in Proposal) (Receipt, error) {
	cred, ok := credentialOf(ctx)
	if !ok {
		return Receipt{}, fmt.Errorf("Propose: %w", ErrProposalNeedsCredential)
	}
	if in.Relation == "" || in.Relation == RelationNote {
		return Receipt{}, fmt.Errorf("Propose: %w", claimErr("relation must be a claim relation"))
	}
	norm, err := normalize(NewNote{Relation: in.Relation, SubjectKind: in.SubjectKind, SubjectID: in.SubjectID, Value: in.Value})
	switch {
	case err != nil:
		return Receipt{}, fmt.Errorf("Propose: %w", err)
	case norm.SubjectKind != SubjectAsset && norm.SubjectKind != SubjectAccount && norm.SubjectKind != SubjectRepo && norm.SubjectKind != SubjectEstate:
		return Receipt{}, fmt.Errorf("Propose: %w", claimErr("subject_kind must be asset, account, repo or estate"))
	}
	if _, scoped := estatescope.From(ctx); scoped && (norm.SubjectKind == SubjectRepo || norm.SubjectKind == SubjectEstate) {
		return Receipt{}, fmt.Errorf("Propose: %w", ErrUnresolved)
	}
	evidence, err := normalizeEvidence(in.Evidence)
	if err != nil {
		return Receipt{}, fmt.Errorf("Propose: %w", err)
	}
	remark, err := normalizeProposalNote(in.Note)
	if err != nil {
		return Receipt{}, fmt.Errorf("Propose: %w", err)
	}
	account, err := s.resolveReferences(ctx, norm, evidence)
	if err != nil {
		return Receipt{}, fmt.Errorf("Propose: %w", err)
	}
	proposer := Proposer{CredentialID: cred.Principal(), CredentialName: cred.Name, UserID: cred.UserID}
	if receipt, found, err := s.citeIdentical(ctx, norm, account, proposer); err != nil {
		return Receipt{}, fmt.Errorf("Propose: %w", err)
	} else if found {
		return receipt, nil
	}
	now := s.now()
	expires := now.Add(AgentMaxExpiry)
	n := Note{
		SubjectKind: norm.SubjectKind, SubjectID: norm.SubjectID, Body: remark, Author: in.Author,
		AuthorKind: AuthorAgent, Status: StatusProposed, ExpiresAt: expires,
		Relation: norm.Relation, Value: norm.Value, Audience: []string{}, VerifyBy: expires,
		Evidence: evidence, Proposer: proposer,
	}
	n.ContentHash = ContentHash(n.SubjectKind, n.SubjectID, n.Relation, n.Value, n.Audience)
	saved, err := s.repo.InsertIfRoom(ctx, n, now, DefaultCaps())
	if err != nil {
		return Receipt{}, fmt.Errorf("Propose: %w", err)
	}
	details := map[string]any{"status": saved.Status, "author_kind": saved.AuthorKind, "expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339)}
	maps.Copy(details, claimAuditDetails(saved))
	s.recordAudit(ctx, AuditActionPropose, saved, in.Author, details)
	return Receipt{ID: saved.ID}, nil
}

// resolveReferences checks that the subject and every cited asset or finding is
// something the caller may see, and returns the account of an asset subject. Every
// way of not resolving is the same ErrUnresolved: a store that cannot be read is
// the only other failure.
func (s *Service) resolveReferences(ctx context.Context, n NewNote, evidence []Evidence) (string, error) {
	if s.evidence == nil {
		return "", errors.New("proposals need an evidence source, which is not configured")
	}
	scope, scoped := estatescope.From(ctx)
	inScope := func(account string) bool { return !scoped || scope.Has(account) }
	assetInScope := func(id string) (string, bool, error) {
		account, found, err := s.evidence.AssetAccount(ctx, id)
		return account, found && inScope(account), err
	}
	var subjectAccount string
	switch n.SubjectKind {
	case SubjectRepo, SubjectEstate:
		// Neither subject belongs to an account; never let a scoped caller
		// propose a claim that another account might later rely on.
		if scoped {
			return "", ErrUnresolved
		}
	case SubjectAccount:
		if !inScope(n.SubjectID) {
			return "", ErrUnresolved
		}
	case SubjectAsset:
		account, ok, err := assetInScope(n.SubjectID)
		if err != nil || !ok {
			return "", unresolved(err)
		}
		subjectAccount = account
	}
	for _, e := range evidence {
		var ok bool
		var err error
		switch e.Kind {
		case EvidenceAsset:
			_, ok, err = assetInScope(e.ID)
		case EvidenceFinding:
			ok, err = s.findingInScope(ctx, e.ID, assetInScope)
		default:
			ok = true
		}
		if err != nil || !ok {
			return "", unresolved(err)
		}
	}
	return subjectAccount, nil
}

// findingInScope reports whether a finding exists and its resource is an asset the caller may see.
func (s *Service) findingInScope(ctx context.Context, id string, assetInScope func(string) (string, bool, error)) (bool, error) {
	resource, found, err := s.evidence.FindingResource(ctx, id)
	if err != nil {
		return false, err
	}
	if _, scoped := estatescope.From(ctx); !scoped {
		return found, nil
	}
	// A finding that is absent gets the same second lookup as one that is hidden,
	// so how long the answer takes says nothing about which it was.
	_, ok, err := assetInScope(resource)
	return found && ok, err
}

func unresolved(err error) error {
	if err != nil {
		return err
	}
	return ErrUnresolved
}

// citeIdentical finds a claim the caller may see that says what the proposal
// says. It records the proposer as citing a declared claim, and does nothing to
// the caller's own earlier proposal. Status never changes: citing is not attesting.
func (s *Service) citeIdentical(ctx context.Context, n NewNote, account string, by Proposer) (Receipt, bool, error) {
	rows, err := s.repo.ListClaims(ctx, []Subject{{n.SubjectKind, n.SubjectID}}, s.now(), by.CredentialID)
	if err != nil {
		return Receipt{}, false, fmt.Errorf("claims: %w", err)
	}
	want := hashValue(n.Relation, n.Value)
	for _, c := range rows {
		if c.Relation != n.Relation || !canRead(ctx, c, account) || !slices.Equal(hashValue(c.Relation, c.Value), want) {
			continue
		}
		if c.Status != StatusProposed {
			if err := s.repo.AddCitation(ctx, c.ID, by.CredentialID); err != nil {
				return Receipt{}, false, fmt.Errorf("cite: %w", err)
			}
		}
		return Receipt{ID: c.ID}, true, nil
	}
	return Receipt{}, false, nil
}

// ProposalView is one proposal as its reviewer reads it: the claim, how far the
// graph agrees with it and the declared claims it contradicts.
type ProposalView struct {
	Evaluated
	Conflicts []Note
}

// Proposals lists the unexpired proposals for a person to review, newest first,
// each with the claims on the same subject and relation that say something else.
// A session only: an API key can neither read nor decide proposals, and a
// credential limited to some accounts is refused by the handler.
func (s *Service) Proposals(ctx context.Context, fromFile bool) ([]ProposalView, error) {
	if viaAPIKey(ctx) {
		return nil, fmt.Errorf("Proposals: %w", ErrNeedsPerson)
	}
	rows, err := s.repo.ListProposed(ctx, s.now(), MaxProposalRows, fromFile)
	if err != nil {
		return nil, fmt.Errorf("Proposals: %w", err)
	}
	evaluated, err := s.evaluate(ctx, rows)
	if err != nil {
		return nil, fmt.Errorf("Proposals: %w", err)
	}
	subjects := make([]Subject, 0, len(rows))
	for _, r := range rows {
		if sub := (Subject{r.SubjectKind, r.SubjectID}); !slices.Contains(subjects, sub) {
			subjects = append(subjects, sub)
		}
	}
	declared, err := s.repo.ListClaims(ctx, subjects, s.now(), "")
	if err != nil {
		return nil, fmt.Errorf("Proposals: conflicts: %w", err)
	}
	out := make([]ProposalView, len(evaluated))
	for i, e := range evaluated {
		out[i] = ProposalView{Evaluated: e}
		want := hashValue(e.Relation, e.Value)
		for _, d := range declared {
			if d.SubjectKind == e.SubjectKind && d.SubjectID == e.SubjectID && d.Relation == e.Relation &&
				!slices.Equal(hashValue(d.Relation, d.Value), want) {
				out[i].Conflicts = append(out[i].Conflicts, d)
			}
		}
	}
	return out, nil
}
