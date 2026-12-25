// Package note owns notes: short free-text context a person (or an agent, until
// a person confirms it) attaches to an asset or a finding, such as "this bucket
// is public on purpose; owned by the data team". Notes are shown wherever an
// assistant or a person looks at the subject. A note row may instead be a
// declared knowledge claim (claim.go): a typed fact no sync can observe, such
// as the repo an asset deploys from, served to assistants with a "use" label
// that says how far to rely on it. They are context only: nothing
// that scores, decides or suppresses may read them (TestScoringAndDecisionPackagesDoNotImportNotes).
package note

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Subject kinds a note can attach to. Plain notes attach to an asset or a
// finding; claims may also attach to an account, a repo or to the whole estate,
// whose subject id is always EstateSubjectID.
const (
	SubjectAsset   = "asset"
	SubjectFinding = "finding"
	SubjectAccount = "account"
	SubjectEstate  = "estate"
	// SubjectRepo is a repo's full name, lower case (owner/name). Only claims attach to one.
	SubjectRepo = "repo"

	EstateSubjectID = "estate"
)

// Who wrote a note, and whether a person has vouched for it.
const (
	AuthorPerson = "person"
	AuthorAgent  = "agent"
	// AuthorSync marks a claim read from a repo's context file (sync.go): no
	// person or agent wrote it.
	AuthorSync = "sync"

	StatusConfirmed = "confirmed"
	StatusProposed  = "proposed"
)

// Limits.
const (
	MaxBodyRunes = 2000
	// MaxSubjectIDBytes bounds subject_id: it is an indexed key, and a very long
	// one is rejected by the index.
	MaxSubjectIDBytes = 512
	// MaxActivePerSubject caps unexpired notes on one asset or finding, so a
	// subject's notes stay readable in an assistant's context window.
	MaxActivePerSubject = 20
	// MaxActiveClaimsPerSubject and MaxActiveClaims cap claims, counted apart from
	// notes so declared knowledge and agent notes never crowd each other out.
	MaxActiveClaimsPerSubject = 50
	MaxActiveClaims           = 2000
	// MaxActiveAgentNotes caps unexpired agent-authored notes across every
	// subject. The per-subject cap alone lets a key spread notes over any number
	// of subject ids; this bounds what an agent can store in total.
	MaxActiveAgentNotes = 5000
	// MaxExpiry caps how far out a person's note may expire.
	MaxExpiry = 365 * 24 * time.Hour
	// maxExpiryGrace absorbs a date picker's day granularity and the client's
	// timezone, as for suppressions.
	maxExpiryGrace = 24 * time.Hour
	// AgentMaxExpiry caps a note written by a caller that may be an agent: the
	// MCP add_note tool, REST on an API key, and an agent's proposal.
	AgentMaxExpiry = 30 * 24 * time.Hour
	// MaxActiveProposalsPerSubject (per principal and subject),
	// MaxActiveProposalsPerCredential (per principal) and MaxActiveProposals cap an
	// agent's unexpired claim proposals, counted apart from declared claims so
	// proposals can never fill a person's room. No cap counts another principal's
	// proposals except the total.
	MaxActiveProposalsPerSubject    = 5
	MaxActiveProposalsPerCredential = 200
	MaxActiveProposals              = 2000
)

// Caps are the limits InsertIfRoom enforces: per subject, and in total.
type Caps struct {
	PerSubject       int // unexpired plain notes on one subject
	PerSubjectClaims int // unexpired claims on one subject
	AgentNotes       int // unexpired agent-authored notes across every subject
	Claims           int // unexpired declared claims across every subject

	PerSubjectProposals int // unexpired proposals by one principal on one subject
	CredentialProposals int // unexpired proposals by one principal
	Proposals           int // unexpired proposals across every subject
}

// DefaultCaps are the limits a service applies.
func DefaultCaps() Caps {
	return Caps{
		PerSubject: MaxActivePerSubject, PerSubjectClaims: MaxActiveClaimsPerSubject,
		AgentNotes: MaxActiveAgentNotes, Claims: MaxActiveClaims,
		PerSubjectProposals: MaxActiveProposalsPerSubject, CredentialProposals: MaxActiveProposalsPerCredential,
		Proposals: MaxActiveProposals,
	}
}

// Note is one piece of context about an asset or a finding. Every note
// expires; an expired note is not returned by reads.
type Note struct {
	ID          string
	SubjectKind string
	SubjectID   string
	Body        string
	Author      string
	AuthorKind  string
	Status      string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	// ConfirmedBy and ConfirmedAt are empty/zero until a person confirms a
	// proposed note.
	ConfirmedBy string
	ConfirmedAt time.Time

	// Relation is RelationNote for a plain note; any other relation makes the
	// row a claim, whose typed fact is Value (canonical JSON). Audience says
	// which scoped credentials may see a claim, VerifyBy when a person should
	// look at it again, ContentHash what was declared. Zero VerifyBy on a plain
	// note means none.
	Relation    string
	Value       json.RawMessage
	Audience    []string
	VerifyBy    time.Time
	ContentHash string

	// An agent's proposal (proposal.go) also carries the evidence it cited, the
	// credential that proposed it and the credentials that later proposed the same
	// claim. VerifiedByOutcomeAt is when a finding on the asset was last seen fixed
	// after the claim was attested while its evidence agreed; zero is never.
	Evidence            []Evidence
	Proposer            Proposer
	Citations           []string
	VerifiedByOutcomeAt time.Time

	// A claim read from a repo's context file has Origin OriginSyncGitHub, the
	// repo that declared it in OriginRef and the blob SHA of the file it was read
	// from in Anchor. SourceUnreadAt is when that file last could not be read; a
	// claim with it set is not served until the file is read again.
	Origin         string
	OriginRef      string
	OriginRefID    string // the repo's GitHub node id: a re-created repo has another
	OriginName     string // the repo's name as GitHub spells it; OriginRef is lower case
	Anchor         string
	SourceUnreadAt time.Time
}

// IsClaim reports whether the row is a declared knowledge claim.
func (n Note) IsClaim() bool { return n.Relation != "" && n.Relation != RelationNote }

// Expired reports whether the note has stopped being returned at now.
func (n Note) Expired(now time.Time) bool { return !now.Before(n.ExpiresAt) }

// NewNote is a request to add a note. Agent is true for a caller that is
// known to be an agent (the MCP tool); the service also treats any request on
// an API key as an agent's.
type NewNote struct {
	SubjectKind string
	SubjectID   string
	Body        string
	Author      string
	ExpiresAt   time.Time
	Agent       bool
	// Relation, Value, Audience and VerifyBy declare a claim (claim.go). Empty
	// Relation is a plain note.
	Relation string
	Value    json.RawMessage
	Audience []string
	VerifyBy time.Time
}

// AuditEvent is one row of the shared insert-only `audit_events` trail
// (ClickHouse). Deleting a note is a hard DELETE and confirming overwrites the
// row, so each add, confirm and delete appends one.
type AuditEvent struct {
	TS         time.Time
	Actor      string
	Action     string // one of the AuditAction* values below
	TargetType string // the note's subject kind
	TargetID   string // the note's subject id
	Details    string // JSON: note id, and the fields that identify what changed
}

// Audit action values written to audit_events.
const (
	AuditActionAdd     = "note.add"
	AuditActionConfirm = "note.confirm"
	AuditActionDelete  = "note.delete"
	AuditActionPropose = "note.propose"
	AuditActionSync    = "note.sync"
	// AuditActorUnknown is recorded when the caller supplied no actor.
	AuditActorUnknown = "unknown"
)

var (
	ErrNotFound           = errors.New("note: not found")
	ErrInvalidSubjectKind = errors.New("note: subject_kind must be asset or finding")
	ErrMissingSubjectID   = errors.New("note: subject_id is required")
	ErrSubjectIDTooLong   = errors.New("note: subject_id is too long")
	ErrInvalidText        = errors.New("note: subject_id and body must be valid UTF-8 without NUL bytes")
	ErrEmptyBody          = errors.New("note: body is required")
	ErrBodyTooLong        = errors.New("note: body is too long")
	ErrMissingExpiry      = errors.New("note: expires_at is required")
	ErrExpiryInPast       = errors.New("note: expires_at must be in the future")
	ErrExpiryTooFar       = errors.New("note: expires_at exceeds the maximum note lifetime")
	// ErrAgentExpiryTooFar: a note from a caller that may be an agent asked for
	// an expiry past AgentMaxExpiry.
	ErrAgentExpiryTooFar = errors.New("note: a note from an API key or agent may last at most 30 days")
	// ErrTooManyNotes: the subject already has MaxActivePerSubject unexpired notes.
	ErrTooManyNotes = errors.New("note: this subject already has the maximum number of notes")
	// ErrInvalidLimit: a listing's limit is outside 1 to MaxListRows.
	ErrInvalidLimit = errors.New("note: limit must be between 1 and 200")
	// ErrTooManyClaims: the subject, or the estate as a whole, holds the maximum number of unexpired claims.
	ErrTooManyClaims = errors.New("note: the maximum number of unexpired claims is reached")
	// ErrTooManyAgentNotes: MaxActiveAgentNotes agent-authored notes are unexpired.
	ErrTooManyAgentNotes = errors.New("note: the maximum number of unexpired agent notes is reached")
	// ErrGapsUnavailable: no store of knowledge gaps is configured.
	ErrGapsUnavailable = errors.New("note: knowledge gaps are not available")
	// ErrNeedsPerson: an API key tried to confirm or delete a note; only a
	// person on a signed-in session may.
	ErrNeedsPerson = errors.New("note: a note can only be confirmed or deleted from a signed-in session")
)

// SubjectKindError rejects a subject_kind and names the kinds the call
// accepts, which differ between plain notes and claim reads. It matches
// ErrInvalidSubjectKind under errors.Is.
type SubjectKindError struct{ Valid string }

func (e SubjectKindError) Error() string { return "note: subject_kind must be " + e.Valid }

func (e SubjectKindError) Is(target error) bool { return target == ErrInvalidSubjectKind }

// Accepted subject kinds, as SubjectKindError names them.
const (
	claimReadSubjectKinds   = "asset, finding, account, repo or estate"
	claimSearchSubjectKinds = "asset, account, repo or estate"
)

// ValidNoteSubjectKind reports whether kind is a subject a plain note can attach to.
func ValidNoteSubjectKind(kind string) bool { return kind == SubjectAsset || kind == SubjectFinding }

// ValidSubjectKind reports whether kind is a subject a note or claim can attach to.
func ValidSubjectKind(kind string) bool {
	switch kind {
	case SubjectAsset, SubjectFinding, SubjectAccount, SubjectEstate, SubjectRepo:
		return true
	}
	return false
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// validID reports whether id has the shape of a note id, so a malformed id is
// "not found" rather than a storage error.
func validID(id string) bool { return uuidPattern.MatchString(id) }

// validText reports whether s can be stored as Postgres text: valid UTF-8 with
// no NUL byte.
func validText(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

// normalize trims and validates a request's subject, relation and body. The
// returned request carries the trimmed, canonical values.
func normalize(in NewNote) (NewNote, error) {
	in.SubjectID = strings.TrimSpace(in.SubjectID)
	in.Body = strings.TrimSpace(in.Body)
	if in.Relation == "" {
		in.Relation = RelationNote
	}
	switch {
	case !ValidRelation(in.Relation):
		return in, ErrInvalidRelation
	case in.Relation == RelationNote && !ValidNoteSubjectKind(in.SubjectKind):
		return in, ErrInvalidSubjectKind
	case in.Relation != RelationNote && !ValidSubjectKind(in.SubjectKind):
		return in, claimErr("subject_kind must be asset, account, repo or estate")
	case in.SubjectID == "":
		return in, ErrMissingSubjectID
	case len(in.SubjectID) > MaxSubjectIDBytes:
		return in, fmt.Errorf("%w: at most %d bytes", ErrSubjectIDTooLong, MaxSubjectIDBytes)
	case !validText(in.SubjectID):
		return in, fmt.Errorf("%w: subject_id", ErrInvalidText)
	}
	if in.Relation != RelationNote {
		return normalizeClaim(in)
	}
	switch {
	case len(in.Value) > 0 || len(in.Audience) > 0 || !in.VerifyBy.IsZero():
		return in, claimErr("value, audience and verify_by apply to a claim; a plain note takes only a body")
	case in.Body == "":
		return in, ErrEmptyBody
	case !validText(in.Body):
		return in, fmt.Errorf("%w: body", ErrInvalidText)
	case utf8.RuneCountInString(in.Body) > MaxBodyRunes:
		return in, fmt.Errorf("%w: at most %d characters", ErrBodyTooLong, MaxBodyRunes)
	}
	return in, nil
}

// validateExpiry checks a requested expiry against now: required, in the
// future, and no further out than MaxExpiry, or AgentMaxExpiry for an agent.
func validateExpiry(now, expiresAt time.Time, agent bool) error {
	switch {
	case expiresAt.IsZero():
		return ErrMissingExpiry
	case !expiresAt.After(now):
		return ErrExpiryInPast
	case expiresAt.After(now.Add(MaxExpiry + maxExpiryGrace)):
		return ErrExpiryTooFar
	case agent && expiresAt.After(now.Add(AgentMaxExpiry+maxExpiryGrace)):
		return ErrAgentExpiryTooFar
	}
	return nil
}
