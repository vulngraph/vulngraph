package note

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Relations a note row can declare. RelationNote is the free-text note; every
// other relation is a claim with a typed value.
const (
	RelationNote            = "note"
	RelationDeploysFrom     = "deploys_from"
	RelationModuleSource    = "module_source"
	RelationAccountableTeam = "accountable_team"
	RelationReviewers       = "reviewers"
	RelationRunbook         = "runbook"
	RelationTracker         = "tracker"
	RelationEscalation      = "escalation"
	RelationGroundRule      = "ground_rule"
	RelationEnvironment     = "environment"
)

// Limits on a claim.
const (
	// MaxClaimFieldRunes bounds every string in a claim's value except a ground rule's text.
	MaxClaimFieldRunes       = 256
	MaxGroundRuleRunes       = 500
	MaxEnvironmentLabelRunes = 64
	MaxReviewerTeams         = 10
	MaxAudienceEntries       = 50
	// DefaultVerifyAfter is how long a claim is trusted before a person should look at it again.
	DefaultVerifyAfter = 90 * 24 * time.Hour
	// AudienceAll lets every credential, scoped or not, see a claim.
	AudienceAll = "*"
)

// Tracker systems a tracker claim may name.
var trackerSystems = []string{"linear", "jira", "github", "other"}

var (
	repoPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$`)
	refPattern     = regexp.MustCompile(`^[A-Za-z0-9._/@+-]+$`)
	accountPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)
)

// ErrInvalidRelation: the relation is not one of the declared relations.
var ErrInvalidRelation = errors.New("note: relation must be note, deploys_from, module_source, accountable_team, reviewers, runbook, tracker, escalation, ground_rule or environment")

// ErrClaimNeedsPerson: a claim is declared by a person on a signed-in session,
// never by an API key or an agent.
var ErrClaimNeedsPerson = errors.New("note: a claim can only be declared from a signed-in session")

// InvalidClaimError says what is wrong with a claim's value, audience or dates.
type InvalidClaimError struct{ Detail string }

func (e InvalidClaimError) Error() string { return "note: invalid claim: " + e.Detail }

func claimErr(format string, args ...any) error {
	return InvalidClaimError{Detail: fmt.Sprintf(format, args...)}
}

// ValidRelation reports whether r is a relation a note row may declare.
func ValidRelation(r string) bool {
	return r == RelationNote || slices.Contains(claimRelations, r)
}

var claimRelations = []string{
	RelationDeploysFrom, RelationModuleSource, RelationAccountableTeam, RelationReviewers,
	RelationRunbook, RelationTracker, RelationEscalation, RelationGroundRule, RelationEnvironment,
}

// checkedRelations are the relations whose truth the recheck job can compare
// with the graph: an asset's declared repo or team against fix_location, an
// account's against how its IaC-attributed resources split.
var checkedRelations = []string{RelationDeploysFrom, RelationModuleSource, RelationAccountableTeam, RelationReviewers}

// CheckedRelations returns the relations the recheck job verifies.
func CheckedRelations() []string { return slices.Clone(checkedRelations) }

// isCheckedRelation reports whether a claim's relation is one the graph can confirm.
func isCheckedRelation(n Note) bool { return slices.Contains(checkedRelations, n.Relation) }

// NeedsCheck reports whether a claim is only as good as its latest recheck:
// an asset's or an account's declared repo or team.
func NeedsCheck(n Note) bool {
	if n.Origin != "" && n.SubjectKind == SubjectRepo {
		return true // the check says the file was read again, by the sync
	}
	return (n.SubjectKind == SubjectAsset || n.SubjectKind == SubjectAccount) && isCheckedRelation(n)
}

// DeclaredRepo returns the repo and path a deploys_from or module_source claim
// declares, and false for any other claim.
func (n Note) DeclaredRepo() (repo, path string, ok bool) {
	if n.Relation != RelationDeploysFrom && n.Relation != RelationModuleSource {
		return "", "", false
	}
	var v repoValue
	if json.Unmarshal(n.Value, &v) != nil || v.Repo == "" {
		return "", "", false
	}
	return v.Repo, v.Path, true
}

// DeclaredTeams returns the team an accountable_team claim names, or the teams
// a reviewers claim names, and nil for any other claim.
func (n Note) DeclaredTeams() []string {
	switch n.Relation {
	case RelationAccountableTeam:
		var v teamValue
		if json.Unmarshal(n.Value, &v) == nil && v.Team != "" {
			return []string{v.Team}
		}
	case RelationReviewers:
		var v teamsValue
		if json.Unmarshal(n.Value, &v) == nil {
			return v.Teams
		}
	}
	return nil
}

// repoRelations are the relations a repo may carry: how to review, run, track
// and escalate work in it, and its own rules. Where it is deployed is a claim
// about an asset or an account, never about the repo.
var repoRelations = []string{RelationReviewers, RelationRunbook, RelationTracker, RelationEscalation, RelationGroundRule}

// relationAllowsSubject reports whether a relation may attach to a subject kind.
func relationAllowsSubject(relation, kind string) bool {
	if kind == SubjectFinding {
		return false // never served, so a claim on one would be declared and never read
	}
	if kind == SubjectRepo {
		return slices.Contains(repoRelations, relation)
	}
	switch relation {
	case RelationDeploysFrom, RelationModuleSource, RelationAccountableTeam, RelationReviewers, RelationEnvironment:
		return kind == SubjectAsset || kind == SubjectAccount
	}
	return true
}

// normalizeClaim validates a claim request: subject, value, audience, and
// verify-by. Expiry is checked by the caller against the clock.
func normalizeClaim(in NewNote) (NewNote, error) {
	switch {
	case in.Body != "":
		return in, claimErr("a claim has no body; put the fact in value")
	case !relationAllowsSubject(in.Relation, in.SubjectKind):
		return in, claimErr("%s cannot attach to a %s", in.Relation, in.SubjectKind)
	case in.SubjectKind == SubjectEstate && in.SubjectID != EstateSubjectID:
		return in, claimErr("an estate claim's subject_id is %q", EstateSubjectID)
	case in.SubjectKind == SubjectAccount && !accountPattern.MatchString(in.SubjectID):
		return in, claimErr("subject_id is not a valid account id")
	case in.SubjectKind == SubjectRepo && !validRepoName(in.SubjectID):
		return in, claimErr("subject_id is not a valid repo, owner/name")
	}
	if in.SubjectKind == SubjectRepo {
		in.SubjectID = strings.ToLower(in.SubjectID)
	}
	value, err := canonicalValue(in.Relation, in.Value)
	if err != nil {
		return in, err
	}
	in.Value = value
	if in.Audience, err = normalizeAudience(in.Audience); err != nil {
		return in, err
	}
	return in, nil
}

type repoValue struct {
	Repo string `json:"repo"`
	Path string `json:"path,omitempty"`
	Ref  string `json:"ref,omitempty"`
}

type teamValue struct {
	Team string `json:"team"`
}

type teamsValue struct {
	Teams []string `json:"teams"`
}

type urlValue struct {
	URL string `json:"url"`
}

type trackerValue struct {
	System string `json:"system"`
	Key    string `json:"key"`
}

type channelValue struct {
	Channel string `json:"channel"`
}

type ruleValue struct {
	Text string `json:"text"`
}

// EnvironmentValue is the team's environment name and its internal risk tier.
type EnvironmentValue struct {
	Label string `json:"label"`
	Tier  string `json:"tier"`
}

// canonicalValue decodes raw into the relation's typed value, rejecting unknown
// fields, and returns it re-encoded: the form that is stored and hashed.
func canonicalValue(relation string, raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil, claimErr("value is required")
	}
	var v any
	var err error
	switch relation {
	case RelationDeploysFrom, RelationModuleSource:
		v, err = decodeRepo(raw)
	case RelationAccountableTeam:
		v, err = decodeTeam(raw)
	case RelationReviewers:
		v, err = decodeTeams(raw)
	case RelationRunbook:
		v, err = decodeRunbook(raw)
	case RelationTracker:
		v, err = decodeTracker(raw)
	case RelationEscalation:
		v, err = decodeEscalation(raw)
	case RelationGroundRule:
		v, err = decodeGroundRule(raw)
	case RelationEnvironment:
		v, err = decodeEnvironment(raw)
	default:
		return nil, ErrInvalidRelation
	}
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonicalValue: %w", err)
	}
	return out, nil
}

func decodeStrict(raw json.RawMessage, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return claimErr("value does not match the relation: %v", err)
	}
	if dec.More() {
		return claimErr("value must be one JSON object")
	}
	return nil
}

func decodeRepo(raw json.RawMessage) (repoValue, error) {
	var v repoValue
	if err := decodeStrict(raw, &v); err != nil {
		return v, err
	}
	v.Repo, v.Path, v.Ref = strings.TrimSpace(v.Repo), strings.TrimSpace(v.Path), strings.TrimSpace(v.Ref)
	if err := checkField("repo", v.Repo); err != nil {
		return v, err
	}
	if !validRepoName(v.Repo) {
		return v, claimErr("repo must be owner/name")
	}
	if v.Path != "" {
		if err := checkField("path", v.Path); err != nil {
			return v, err
		}
		if path.Clean(v.Path) == "." {
			return v, claimErr("path must name a file or directory in the repo; leave it out for the whole repo")
		}
		if strings.HasPrefix(v.Path, "/") || strings.Contains(v.Path, `\`) || slices.Contains(strings.Split(v.Path, "/"), "..") {
			return v, claimErr("path must be relative to the repo and contain no ..")
		}
	}
	if v.Ref != "" {
		if err := checkField("ref", v.Ref); err != nil {
			return v, err
		}
		if !refPattern.MatchString(v.Ref) {
			return v, claimErr("ref may hold only letters, digits and . _ / @ + -")
		}
	}
	return v, nil
}

// validRepoName reports whether s is owner/name in the form decodeRepo accepts.
func validRepoName(s string) bool {
	return repoPattern.MatchString(s) && !strings.HasSuffix(s, "/.") && !strings.HasSuffix(s, "/..")
}

func decodeTeam(raw json.RawMessage) (teamValue, error) {
	var v teamValue
	if err := decodeStrict(raw, &v); err != nil {
		return v, err
	}
	v.Team = strings.TrimSpace(v.Team)
	return v, checkField("team", v.Team)
}

func decodeTeams(raw json.RawMessage) (teamsValue, error) {
	var v teamsValue
	if err := decodeStrict(raw, &v); err != nil {
		return v, err
	}
	if len(v.Teams) == 0 || len(v.Teams) > MaxReviewerTeams {
		return v, claimErr("teams must hold 1 to %d teams", MaxReviewerTeams)
	}
	for i, t := range v.Teams {
		v.Teams[i] = strings.TrimSpace(t)
		if err := checkField("teams", v.Teams[i]); err != nil {
			return v, err
		}
	}
	return v, nil
}

func decodeRunbook(raw json.RawMessage) (urlValue, error) {
	var v urlValue
	if err := decodeStrict(raw, &v); err != nil {
		return v, err
	}
	v.URL = strings.TrimSpace(v.URL)
	if err := checkField("url", v.URL); err != nil {
		return v, err
	}
	u, err := url.Parse(v.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return v, claimErr("url must be an https URL without credentials")
	}
	return v, nil
}

func decodeTracker(raw json.RawMessage) (trackerValue, error) {
	var v trackerValue
	if err := decodeStrict(raw, &v); err != nil {
		return v, err
	}
	v.System, v.Key = strings.TrimSpace(v.System), strings.TrimSpace(v.Key)
	if !slices.Contains(trackerSystems, v.System) {
		return v, claimErr("system must be one of %s", strings.Join(trackerSystems, ", "))
	}
	return v, checkField("key", v.Key)
}

func decodeEscalation(raw json.RawMessage) (channelValue, error) {
	var v channelValue
	if err := decodeStrict(raw, &v); err != nil {
		return v, err
	}
	v.Channel = strings.TrimSpace(v.Channel)
	return v, checkField("channel", v.Channel)
}

func decodeGroundRule(raw json.RawMessage) (ruleValue, error) {
	var v ruleValue
	if err := decodeStrict(raw, &v); err != nil {
		return v, err
	}
	v.Text = strings.TrimSpace(v.Text)
	switch {
	case v.Text == "":
		return v, claimErr("text is required")
	case !validText(v.Text):
		return v, claimErr("text must be valid UTF-8 without NUL bytes")
	case utf8.RuneCountInString(v.Text) > MaxGroundRuleRunes:
		return v, claimErr("text may be at most %d characters", MaxGroundRuleRunes)
	case strings.IndexFunc(v.Text, func(r rune) bool { return r != '\n' && isHidden(r) }) >= 0:
		return v, claimErr("text must not contain control or invisible formatting characters")
	}
	return v, nil
}

func decodeEnvironment(raw json.RawMessage) (EnvironmentValue, error) {
	var v EnvironmentValue
	if err := decodeStrict(raw, &v); err != nil {
		return v, err
	}
	if strings.IndexFunc(v.Label, isHidden) >= 0 {
		return v, claimErr("label must not contain control or invisible formatting characters")
	}
	v.Label = strings.TrimSpace(v.Label)
	if v.Label == "" || v.Tier == "" {
		return v, claimErr("label and tier are required for environment")
	}
	if !validText(v.Label) {
		return v, claimErr("label must be valid UTF-8 without NUL bytes")
	}
	if utf8.RuneCountInString(v.Label) > MaxEnvironmentLabelRunes {
		return v, claimErr("label may be at most %d characters", MaxEnvironmentLabelRunes)
	}
	if v.Tier != "prod" && v.Tier != "staging" && v.Tier != "dev" {
		return v, claimErr("tier must be prod, staging or dev")
	}
	return v, nil
}

// isHidden reports whether r is a control character (Cc) or an invisible
// formatting character (Cf, such as a zero-width space or a bidi override).
func isHidden(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }

// checkField requires a non-empty single-line string of at most MaxClaimFieldRunes.
func checkField(name, s string) error {
	switch {
	case s == "":
		return claimErr("%s is required", name)
	case !validText(s):
		return claimErr("%s must be valid UTF-8 without NUL bytes", name)
	case utf8.RuneCountInString(s) > MaxClaimFieldRunes:
		return claimErr("%s may be at most %d characters", name, MaxClaimFieldRunes)
	case strings.IndexFunc(s, isHidden) >= 0:
		return claimErr("%s must not contain control or invisible formatting characters", name)
	}
	return nil
}

// normalizeAudience validates an audience: "*" (alone, once present it stands
// for the rest) or account ids, sorted and deduplicated. Empty is valid and
// means no scoped credential sees the claim.
func normalizeAudience(in []string) ([]string, error) {
	if len(in) > MaxAudienceEntries {
		return nil, claimErr("audience may hold at most %d entries", MaxAudienceEntries)
	}
	out := make([]string, 0, len(in))
	for _, a := range in {
		a = strings.TrimSpace(a)
		switch {
		case a == AudienceAll:
			return []string{AudienceAll}, nil
		case !accountPattern.MatchString(a):
			return nil, claimErr("audience entries are account ids or *")
		}
		out = append(out, a)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// resolveVerifyBy returns the date a claim should next be looked at: the
// requested one, or DefaultVerifyAfter from now but never past the expiry.
func resolveVerifyBy(now, expiresAt, requested time.Time) (time.Time, error) {
	if requested.IsZero() {
		return minTime(now.Add(DefaultVerifyAfter), expiresAt), nil
	}
	switch {
	case !requested.After(now):
		return time.Time{}, claimErr("verify_by must be in the future")
	case requested.After(expiresAt):
		return time.Time{}, claimErr("verify_by must be at or before expires_at")
	}
	return requested, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// hashValue is the value as it is hashed: a repo lowercased (GitHub names are
// case-insensitive) and reviewer teams sorted and deduplicated, so the same
// declaration written two ways hashes alike.
func hashValue(relation string, value json.RawMessage) json.RawMessage {
	var out any
	switch relation {
	case RelationDeploysFrom, RelationModuleSource:
		var v repoValue
		if json.Unmarshal(value, &v) != nil {
			return value
		}
		v.Repo = strings.ToLower(v.Repo)
		out = v
	case RelationReviewers:
		var v teamsValue
		if json.Unmarshal(value, &v) != nil {
			return value
		}
		slices.Sort(v.Teams)
		v.Teams = slices.Compact(v.Teams)
		out = v
	default:
		return value
	}
	b, err := json.Marshal(out)
	if err != nil {
		return value
	}
	return b
}

// ContentHash identifies what a claim declares: its subject, relation, typed
// value and audience. value must be canonical (canonicalValue).
func ContentHash(kind, id, relation string, value json.RawMessage, audience []string) string {
	value = hashValue(relation, value)
	sorted := slices.Clone(audience)
	slices.Sort(sorted)
	if sorted == nil {
		sorted = []string{}
	}
	b, _ := json.Marshal(struct {
		Kind     string          `json:"subject_kind"`
		ID       string          `json:"subject_id"`
		Relation string          `json:"relation"`
		Value    json.RawMessage `json:"value"`
		Audience []string        `json:"audience"`
	}{kind, id, relation, value, sorted})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PageCursor marks where a listing of claims resumes: the last row returned.
type PageCursor struct {
	CreatedAt time.Time
	ID        string
}

// ErrInvalidCursor: the cursor is not one a listing returned.
var ErrInvalidCursor = errors.New("note: cursor is not valid")

// Encode returns the opaque form of the cursor.
func (c PageCursor) Encode() string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + c.ID))
}

// DecodeCursor parses what Encode returned.
func DecodeCursor(s string) (PageCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return PageCursor{}, ErrInvalidCursor
	}
	ts, id, ok := strings.Cut(string(raw), "|")
	at, perr := time.Parse(time.RFC3339Nano, ts)
	if !ok || perr != nil || !validID(id) || at.Year() < 2000 || at.Year() > 2100 {
		return PageCursor{}, ErrInvalidCursor
	}
	return PageCursor{CreatedAt: at, ID: id}, nil
}
