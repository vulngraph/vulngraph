package skill

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Repo stores the revisions of estate skills. PGRepo implements it.
type Repo interface {
	// Latest returns the latest revision of every skill that is not deleted.
	Latest(ctx context.Context) ([]Record, error)
	// Get returns the latest revision of one skill (ErrNotFound if absent or deleted).
	Get(ctx context.Context, name string) (Record, error)
	// Versions returns up to MaxVersionsShown revisions of one skill, newest first.
	Versions(ctx context.Context, name string) ([]Record, error)
	// Install stores rec as the next revision of its name, deciding under a lock
	// from the latest revision it re-reads: ErrStale when that revision's digest
	// is not expected ("" for a skill the caller saw as new), nothing changed when
	// the content is already installed, and an update takes that row's flags
	// (ErrTooManySkills past MaxEstateSkills).
	Install(ctx context.Context, rec Record, expected string) (InstallResult, error)
	// SetFlags changes the flags of the latest revision; a nil flag stays as it is.
	// A non-empty expected that is not its digest is ErrStale.
	SetFlags(ctx context.Context, name string, enabled, required *bool, expected string) (Record, error)
	// Delete marks every revision deleted and keeps the text (ErrNotFound if none is live).
	Delete(ctx context.Context, name string) error
}

// AuditRecorder writes the audit_events row of a change that has taken
// effect (audit.Service).
type AuditRecorder interface {
	Record(ctx context.Context, action, targetType, targetID string, details map[string]any)
}

// Service installs, serves and audits skills.
type Service struct {
	repo      Repo
	builtins  []Skill
	audit     AuditRecorder // nil = no audit rows (tests)
	knownTool func(string) bool
}

// NewService serves the built-in skills and the estate skills in repo.
func NewService(repo Repo, builtins []Skill) *Service {
	return &Service{repo: repo, builtins: builtins}
}

// WithAudit records installs, updates, flag changes and deletes in audit_events.
func (s *Service) WithAudit(a AuditRecorder) *Service { s.audit = a; return s }

// WithKnownTools makes an install refuse a skill whose requires_tools names a
// tool this server does not serve. Without it any tool name passes.
func (s *Service) WithKnownTools(f func(string) bool) *Service { s.knownTool = f; return s }

func (s *Service) record(ctx context.Context, action, name string, details map[string]any) {
	if s.audit != nil {
		s.audit.Record(ctx, action, AuditTarget, name, details)
	}
}

// personOnly refuses a caller on an API key, an agent identity or an OAuth
// token: only a signed-in session installs, changes or deletes a skill.
func personOnly(ctx context.Context) error {
	if _, ok := auth.APIKeyFromContext(ctx); ok {
		return ErrNeedsPerson
	}
	return nil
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

func (s *Service) builtin(name string) (Skill, bool) {
	i := slices.IndexFunc(s.builtins, func(b Skill) bool { return b.Name == name })
	if i < 0 {
		return Skill{}, false
	}
	return s.builtins[i], true
}

// List returns every skill, built-in and estate, by name, with whether it is
// enabled. A stored skill that no longer parses is listed with its Problem and
// is never served.
func (s *Service) List(ctx context.Context) ([]Entry, error) {
	recs, err := s.repo.Latest(ctx)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	out := make([]Entry, 0, len(s.builtins)+len(recs))
	for _, b := range s.builtins {
		out = append(out, Entry{Skill: b, Source: SourceBuiltin, Enabled: true})
	}
	for _, r := range recs {
		if _, shadowed := s.builtin(r.Name); shadowed {
			continue
		}
		out = append(out, s.entry(ctx, r))
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// entry reads a stored revision. Content that no longer parses is not served:
// it keeps its name and digest and carries the reason.
func (s *Service) entry(ctx context.Context, r Record) Entry {
	e := Entry{
		Source: SourceEstate, Enabled: r.Enabled, Required: r.Required, Revision: r.Revision,
		InstalledBy: r.InstalledBy, InstalledAt: r.InstalledAt,
	}
	parsed, err := Parse(r.Content)
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Str("skill", r.Name).Msg("skill: stored skill no longer parses; it is not served")
		e.Skill = Skill{Manifest: Manifest{Name: r.Name, Version: r.Version}, Digest: r.Digest}
		e.Problem, e.Enabled = err.Error(), false
		return e
	}
	e.Skill = parsed
	return e
}

// Enabled returns the skills an agent may load: every built-in and each
// enabled estate skill that parses.
func (s *Service) Enabled(ctx context.Context) ([]Entry, error) {
	all, err := s.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("Enabled: %w", err)
	}
	return slices.DeleteFunc(all, func(e Entry) bool { return !e.Enabled || e.Problem != "" }), nil
}

// Load returns one enabled skill, or ErrNotFound for a skill that is unknown,
// disabled or no longer parses.
func (s *Service) Load(ctx context.Context, name string) (Entry, error) {
	all, err := s.Enabled(ctx)
	if err != nil {
		return Entry{}, fmt.Errorf("Load: %w", err)
	}
	i := slices.IndexFunc(all, func(e Entry) bool { return e.Name == name })
	if i < 0 {
		return Entry{}, fmt.Errorf("Load: %w", ErrNotFound)
	}
	return all[i], nil
}

// Hints returns the names of at most MaxHints enabled skills that apply to c,
// restricted to those allow accepts (nil allows all).
func (s *Service) Hints(ctx context.Context, c MatchContext, allow func(string) bool) ([]string, error) {
	all, err := s.Enabled(ctx)
	if err != nil {
		return nil, fmt.Errorf("Hints: %w", err)
	}
	if allow != nil {
		all = slices.DeleteFunc(all, func(e Entry) bool { return !allow(e.Name) })
	}
	return Hints(all, c), nil
}

// Detail is one skill with its stored revisions (none for a built-in).
type Detail struct {
	Entry
	Versions []Record
}

// Get returns one skill, enabled or not, with its revisions.
func (s *Service) Get(ctx context.Context, name string) (Detail, error) {
	if b, ok := s.builtin(name); ok {
		return Detail{Entry: Entry{Skill: b, Source: SourceBuiltin, Enabled: true}}, nil
	}
	if !ValidName(name) {
		return Detail{}, fmt.Errorf("Get: %w", ErrNotFound)
	}
	r, err := s.repo.Get(ctx, name)
	if err != nil {
		return Detail{}, fmt.Errorf("Get: %w", err)
	}
	vs, err := s.repo.Versions(ctx, name)
	if err != nil {
		return Detail{}, fmt.Errorf("Get: %w", err)
	}
	return Detail{Entry: s.entry(ctx, r), Versions: vs}, nil
}

// Change says what installing a SKILL.md would do.
const (
	ChangeNew       = "new"
	ChangeUpdate    = "update"
	ChangeUnchanged = "unchanged"
)

// Preview is a validated SKILL.md and what installing it would do. It writes nothing.
type Preview struct {
	Skill         Skill
	Change        string
	CurrentDigest string
}

// Preview validates content and reports whether installing it is a new skill,
// an update or no change, so a person can confirm the digest before it is installed.
func (s *Service) Preview(ctx context.Context, content string) (Preview, error) {
	if err := personOnly(ctx); err != nil {
		return Preview{}, fmt.Errorf("Preview: %w", err)
	}
	sk, err := s.check(content)
	if err != nil {
		return Preview{}, fmt.Errorf("Preview: %w", err)
	}
	p := Preview{Skill: sk, Change: ChangeNew}
	cur, err := s.repo.Get(ctx, sk.Name)
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return Preview{}, fmt.Errorf("Preview: %w", err)
	default:
		p.CurrentDigest, p.Change = cur.Digest, ChangeUpdate
		if cur.Digest == sk.Digest {
			p.Change = ChangeUnchanged
		}
	}
	return p, nil
}

// check parses content and refuses what cannot be installed: a built-in name,
// a tool this server does not serve.
func (s *Service) check(content string) (Skill, error) {
	sk, err := Parse(content)
	if err != nil {
		return Skill{}, err
	}
	if _, ok := s.builtin(sk.Name); ok {
		return Skill{}, ErrBuiltin
	}
	if s.knownTool != nil {
		for _, t := range sk.RequiresTools {
			if !s.knownTool(t) {
				return Skill{}, fmt.Errorf("%w: %q", ErrUnknownTool, t)
			}
		}
	}
	return sk, nil
}

// InstallInput is a request to install or update a skill.
type InstallInput struct {
	Content string
	// IfDigest is the digest the person confirmed. It must equal the digest of
	// Content, and an update needs it.
	IfDigest string
	// ExpectedDigest is the digest of the installed revision the person reviewed
	// this against (Preview's CurrentDigest), "" for a skill that was new. The
	// install is refused with ErrStale if the stored skill is not that.
	ExpectedDigest string
	// Enabled and Required apply to a new skill; an update keeps the flags of
	// the revision it replaces.
	Enabled  bool
	Required bool
}

// Install stores content as a new skill, or as a new revision of an installed
// one when IfDigest confirms the new content and ExpectedDigest names the
// revision it replaces. The old revisions stay. Installing the content the skill
// already has changes nothing. The checks against the stored revision are made
// by the repository under its lock, so two admins cannot overwrite each other.
func (s *Service) Install(ctx context.Context, in InstallInput) (Entry, string, error) {
	if err := personOnly(ctx); err != nil {
		return Entry{}, "", fmt.Errorf("Install: %w", err)
	}
	sk, err := s.check(in.Content)
	if err != nil {
		return Entry{}, "", fmt.Errorf("Install: %w", err)
	}
	if (in.ExpectedDigest != "" || in.IfDigest != "") && in.IfDigest != sk.Digest {
		return Entry{}, "", fmt.Errorf("Install: %w", ErrDigestMismatch)
	}
	res, err := s.repo.Install(ctx, Record{
		Name: sk.Name, Version: sk.Version, Digest: sk.Digest, Content: sk.Content, InstalledBy: actor(ctx),
		Enabled: in.Enabled, Required: in.Required,
	}, in.ExpectedDigest)
	if err != nil {
		return Entry{}, "", fmt.Errorf("Install: %w", err)
	}
	if !res.Changed {
		return s.entry(ctx, res.Record), ChangeUnchanged, nil
	}
	saved := res.Record
	action, change := AuditActionInstall, ChangeNew
	details := map[string]any{
		"version": saved.Version, "digest": saved.Digest, "revision": saved.Revision,
		"enabled": saved.Enabled, "required": saved.Required, "requires_tools": sk.RequiresTools,
	}
	if res.Previous != nil {
		action, change = AuditActionUpdate, ChangeUpdate
		details["previous_digest"], details["previous_version"] = res.Previous.Digest, res.Previous.Version
	}
	s.record(ctx, action, saved.Name, details)
	return s.entry(ctx, saved), change, nil
}

// SetFlags enables, disables, requires or stops requiring the installed skill
// (a nil flag is left as it is). Each flag that changes is audited; asking for
// the state a skill is already in changes and audits nothing. Turning a flag
// on needs ifDigest, the digest of the revision the person reviewed; the
// repository refuses another digest with ErrStale, in the statement that
// changes the flag.
func (s *Service) SetFlags(ctx context.Context, name string, enabled, required *bool, ifDigest string) (Entry, error) {
	if err := personOnly(ctx); err != nil {
		return Entry{}, fmt.Errorf("SetFlags: %w", err)
	}
	if _, ok := s.builtin(name); ok {
		return Entry{}, fmt.Errorf("SetFlags: %w", ErrBuiltin)
	}
	if !ValidName(name) {
		return Entry{}, fmt.Errorf("SetFlags: %w", ErrNotFound)
	}
	if ifDigest == "" && ((enabled != nil && *enabled) || (required != nil && *required)) {
		return Entry{}, fmt.Errorf("SetFlags: %w", ErrDigestMismatch)
	}
	cur, err := s.repo.Get(ctx, name)
	if err != nil {
		return Entry{}, fmt.Errorf("SetFlags: %w", err)
	}
	if (enabled == nil || *enabled == cur.Enabled) && (required == nil || *required == cur.Required) {
		return s.entry(ctx, cur), nil
	}
	saved, err := s.repo.SetFlags(ctx, name, enabled, required, ifDigest)
	if err != nil {
		return Entry{}, fmt.Errorf("SetFlags: %w", err)
	}
	details := map[string]any{"digest": saved.Digest, "version": saved.Version, "revision": saved.Revision}
	if enabled != nil && *enabled != cur.Enabled {
		s.record(ctx, flagAction(*enabled, AuditActionEnable, AuditActionDisable), name, details)
	}
	if required != nil && *required != cur.Required {
		s.record(ctx, flagAction(*required, AuditActionRequire, AuditActionUnrequire), name, details)
	}
	return s.entry(ctx, saved), nil
}

func flagAction(on bool, yes, no string) string {
	if on {
		return yes
	}
	return no
}

// Delete removes an installed skill from use. Its revisions stay in storage and
// the audit row keeps the digest of what was removed.
func (s *Service) Delete(ctx context.Context, name string) error {
	if err := personOnly(ctx); err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if _, ok := s.builtin(name); ok {
		return fmt.Errorf("Delete: %w", ErrBuiltin)
	}
	if !ValidName(name) {
		return fmt.Errorf("Delete: %w", ErrNotFound)
	}
	cur, err := s.repo.Get(ctx, name)
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if err := s.repo.Delete(ctx, name); err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	s.record(ctx, AuditActionDelete, name, map[string]any{
		"digest": cur.Digest, "version": cur.Version, "revision": cur.Revision, "enabled": cur.Enabled, "required": cur.Required,
	})
	return nil
}
