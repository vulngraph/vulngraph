// Package skill holds investigation procedures ("skills") that agents load on
// demand over MCP. A skill is a SKILL.md file: YAML frontmatter that names it
// and says where it applies, then a markdown body that says how to
// investigate. It is installed like software and pinned by its sha256 digest.
// A skill never grants permission: the server checks every tool call, and a
// change still needs a person's approval.
package skill

import (
	"errors"
	"time"
)

// Where a skill comes from.
const (
	// SourceBuiltin skills ship in the binary and change only with a release.
	SourceBuiltin = "builtin"
	// SourceEstate skills are installed by an admin from a signed-in session.
	SourceEstate = "estate"
)

// Limits on a skill.
const (
	MaxNameLen        = 64
	MaxDescriptionLen = 1024
	MaxVersionLen     = 64
	// MaxBodyBytes bounds the markdown body, so one skill cannot crowd out an agent's context.
	MaxBodyBytes = 20 * 1024
	// MaxFrontmatterBytes bounds the YAML header.
	MaxFrontmatterBytes = 4 * 1024
	// MaxListEntries bounds each applies_to list and requires_tools.
	MaxListEntries = 20
	MaxEntryLen    = 128
	// MaxEstateSkills bounds the estate skills (names, not revisions).
	MaxEstateSkills = 100
	// MaxHints bounds the skill names suggested in an investigation response.
	MaxHints = 5
	// MaxVersionsShown bounds the revision list of one skill.
	MaxVersionsShown = 50
)

// Manifest is the frontmatter of a SKILL.md.
type Manifest struct {
	Name        string
	Description string
	Version     string
	AppliesTo   AppliesTo
	// RequiresTools names the MCP tools the procedure calls.
	RequiresTools []string
}

// AppliesTo says what a skill is for. An empty AppliesTo means a general
// procedure that applies to any investigation; otherwise the skill applies
// when any one list has a match.
type AppliesTo struct {
	// CheckIDs are finding check ids; an entry ending in * is a prefix.
	CheckIDs []string
	// AssetTypes are asset types, such as s3_bucket.
	AssetTypes []string
	// Relations are knowledge relations, such as deploys_from.
	Relations []string
}

// Skill is a parsed SKILL.md.
type Skill struct {
	Manifest
	Body string
	// Digest is the sha256 (hex) of Content.
	Digest string
	// Content is the SKILL.md text as stored, with LF line endings.
	Content string
}

// Record is one stored revision of an estate skill.
type Record struct {
	ID          string
	Name        string
	Revision    int
	Version     string
	Digest      string
	Content     string
	InstalledBy string
	InstalledAt time.Time
	Enabled     bool
	Required    bool
}

// InstallResult is what an install did. Previous is the revision it replaced,
// nil for a new skill. Changed is false when the content was already installed.
type InstallResult struct {
	Record   Record
	Previous *Record
	Changed  bool
}

// Entry is a skill as the index and the REST API show it.
type Entry struct {
	Skill
	Source      string
	Enabled     bool
	Required    bool
	Revision    int
	InstalledBy string
	InstalledAt time.Time
	// Problem is set when stored content no longer parses; such an entry is
	// never served to an agent.
	Problem string
}

// MatchContext is what an investigation knows, for matching applies_to.
type MatchContext struct {
	CheckIDs  []string
	AssetType string
	Relations []string
}

// Audit actions written to audit_events, target type AuditTarget and the
// skill name as the target id.
const (
	AuditTarget          = "skill"
	AuditActionInstall   = "skill.install"
	AuditActionUpdate    = "skill.update"
	AuditActionEnable    = "skill.enable"
	AuditActionDisable   = "skill.disable"
	AuditActionRequire   = "skill.require"
	AuditActionUnrequire = "skill.unrequire"
	AuditActionDelete    = "skill.delete"
)

var (
	ErrNotFound = errors.New("skill: not found")
	// ErrNeedsPerson: only a signed-in person may install, change or delete a skill.
	ErrNeedsPerson = errors.New("skill: only a signed-in person can change skills")
	// ErrBuiltin: a built-in skill cannot be changed or replaced.
	ErrBuiltin = errors.New("skill: a built-in skill cannot be changed, replaced or deleted")
	// ErrDigestMismatch: if_digest is missing, or is not the digest of the content sent.
	ErrDigestMismatch = errors.New("skill: if_digest does not match the digest of the content")
	// ErrStale: the skill is not what the caller reviewed (another install, or a delete, got there first).
	ErrStale         = errors.New("skill: changed since it was reviewed")
	ErrTooManySkills = errors.New("skill: too many installed skills")
	ErrUnknownTool   = errors.New("skill: requires_tools names a tool this server does not serve")
)

// InvalidError is a SKILL.md the validator refused; Detail says what to fix.
type InvalidError struct{ Detail string }

func (e InvalidError) Error() string { return "skill: invalid SKILL.md: " + e.Detail }
