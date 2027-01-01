package skill

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

type fakeRepo struct {
	rows   []Record // every revision, in insert order
	gone   map[string]bool
	getErr error
}

func newFakeRepo() *fakeRepo { return &fakeRepo{gone: map[string]bool{}} }

func (f *fakeRepo) latest(name string) (Record, bool) {
	var out Record
	var found bool
	for _, r := range f.rows {
		if r.Name == name && (!found || r.Revision > out.Revision) {
			out, found = r, true
		}
	}
	return out, found && !f.gone[name]
}

func (f *fakeRepo) Latest(context.Context) ([]Record, error) {
	var out []Record
	seen := map[string]bool{}
	for _, r := range f.rows {
		if !seen[r.Name] {
			seen[r.Name] = true
			if l, ok := f.latest(r.Name); ok {
				out = append(out, l)
			}
		}
	}
	return out, nil
}

func (f *fakeRepo) Get(_ context.Context, name string) (Record, error) {
	if f.getErr != nil {
		return Record{}, f.getErr
	}
	r, ok := f.latest(name)
	if !ok {
		return Record{}, ErrNotFound
	}
	return r, nil
}

func (f *fakeRepo) Versions(_ context.Context, name string) ([]Record, error) {
	var out []Record
	for _, r := range f.rows {
		if r.Name == name && !f.gone[name] {
			out = append([]Record{r}, out...)
		}
	}
	return out, nil
}

// Install mirrors PGRepo.Install: the decision is made on the latest row, at the moment of the call.
func (f *fakeRepo) Install(_ context.Context, rec Record, expected string) (InstallResult, error) {
	latest, live := f.latest(rec.Name)
	var previous *Record
	switch {
	case live && latest.Digest != expected, !live && expected != "":
		return InstallResult{}, ErrStale
	case live:
		if latest.Digest == rec.Digest {
			return InstallResult{Record: latest}, nil
		}
		previous = &latest
		rec.Enabled, rec.Required = latest.Enabled, latest.Required
	default:
		liveNames := map[string]bool{}
		for _, r := range f.rows {
			if !f.gone[r.Name] {
				liveNames[r.Name] = true
			}
		}
		if len(liveNames) >= MaxEstateSkills {
			return InstallResult{}, ErrTooManySkills
		}
	}
	rev := 1
	for i, r := range f.rows {
		if r.Name == rec.Name {
			rev = max(rev, r.Revision+1)
			f.rows[i].Enabled, f.rows[i].Required = false, false
		}
	}
	delete(f.gone, rec.Name)
	rec.Revision, rec.ID, rec.InstalledAt = rev, fmt.Sprintf("id-%d", len(f.rows)), time.Unix(1700000000, 0)
	f.rows = append(f.rows, rec)
	return InstallResult{Record: rec, Previous: previous, Changed: true}, nil
}

func (f *fakeRepo) SetFlags(_ context.Context, name string, enabled, required *bool, expected string) (Record, error) {
	cur, ok := f.latest(name)
	if !ok {
		return Record{}, ErrNotFound
	}
	if expected != "" && cur.Digest != expected {
		return Record{}, ErrStale
	}
	for i := range f.rows {
		if f.rows[i].Name == name && f.rows[i].Revision == cur.Revision {
			if enabled != nil {
				f.rows[i].Enabled = *enabled
			}
			if required != nil {
				f.rows[i].Required = *required
			}
			return f.rows[i], nil
		}
	}
	return Record{}, ErrNotFound
}

func (f *fakeRepo) Delete(_ context.Context, name string) error {
	if _, ok := f.latest(name); !ok {
		return ErrNotFound
	}
	f.gone[name] = true
	return nil
}

type auditRow struct {
	Action, Target, ID string
	Details            map[string]any
}

type fakeAudit struct{ rows []auditRow }

func (f *fakeAudit) Record(_ context.Context, action, target, id string, details map[string]any) {
	f.rows = append(f.rows, auditRow{action, target, id, details})
}

func (f *fakeAudit) actions() []string {
	var out []string
	for _, r := range f.rows {
		out = append(out, r.Action)
	}
	return out
}

func skillText(name, version, body string) string {
	return "---\nname: " + name + "\ndescription: Does " + name + ".\nversion: " + version + "\nrequires_tools: [get_asset_context]\n---\n" + body + "\n"
}

func adminCtx() context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "admin@b.example", Role: auth.RoleAdmin})
}

func keyCtx() context.Context {
	return auth.ContextWithAPIKey(adminCtx(), auth.APIKeyRecord{ID: "k1", UserID: "u1", Scope: "admin"})
}

func newTestService(t *testing.T) (*Service, *fakeRepo, *fakeAudit) {
	t.Helper()
	repo, audit := newFakeRepo(), &fakeAudit{}
	builtins, err := Builtins()
	require.NoError(t, err)
	svc := NewService(repo, builtins).WithAudit(audit).WithKnownTools(func(n string) bool {
		return slices.Contains([]string{"get_asset_context", "investigate_resource", "propose_fix", "get_finding_context"}, n)
	})
	return svc, repo, audit
}

func install(t *testing.T, svc *Service, content string, enabled bool) Entry {
	t.Helper()
	e, _, err := svc.Install(adminCtx(), InstallInput{Content: content, IfDigest: Digest(content), Enabled: enabled})
	require.NoError(t, err)
	return e
}

func TestInstall_NewSkillIsStoredPinnedAndAudited(t *testing.T) {
	svc, repo, audit := newTestService(t)
	content := skillText("triage-bucket", "1.0.0", "Read the bucket.")

	e, change, err := svc.Install(adminCtx(), InstallInput{Content: content, IfDigest: Digest(content), Enabled: true, Required: true})
	require.NoError(t, err)
	require.Equal(t, ChangeNew, change)
	require.Equal(t, SourceEstate, e.Source)
	require.Equal(t, Digest(content), e.Digest)
	require.True(t, e.Enabled)
	require.True(t, e.Required)
	require.Equal(t, "admin@b.example", e.InstalledBy)
	require.Len(t, repo.rows, 1)
	require.Equal(t, content, repo.rows[0].Content)

	require.Equal(t, []string{AuditActionInstall}, audit.actions())
	row := audit.rows[0]
	require.Equal(t, AuditTarget, row.Target)
	require.Equal(t, "triage-bucket", row.ID)
	require.Equal(t, Digest(content), row.Details["digest"])
	require.Equal(t, "1.0.0", row.Details["version"])
	require.Equal(t, 1, row.Details["revision"])
	require.Equal(t, true, row.Details["enabled"])
}

func TestInstall_NewSkillWithoutIfDigestIsAllowedButAWrongOneIsNot(t *testing.T) {
	svc, repo, _ := newTestService(t)
	content := skillText("a-skill", "1", "x")

	_, _, err := svc.Install(adminCtx(), InstallInput{Content: content})
	require.NoError(t, err)

	_, _, err = svc.Install(adminCtx(), InstallInput{Content: skillText("b-skill", "1", "x"), IfDigest: strings.Repeat("0", 64)})
	require.ErrorIs(t, err, ErrDigestMismatch)
	require.Len(t, repo.rows, 1, "a refused install stores nothing")
}

func TestInstall_UpdateNeedsTheNewDigestAndKeepsOldVersions(t *testing.T) {
	svc, repo, audit := newTestService(t)
	v1 := skillText("a-skill", "1.0.0", "old procedure")
	v2 := skillText("a-skill", "1.1.0", "new procedure")
	e1 := install(t, svc, v1, true)
	_, err := svc.SetFlags(adminCtx(), "a-skill", nil, ptr(true), Digest(v1))
	require.NoError(t, err)
	require.True(t, e1.Enabled)

	for name, digest := range map[string]string{"missing": "", "digest of the old content": Digest(v1), "garbage": "abc"} {
		_, _, err := svc.Install(adminCtx(), InstallInput{Content: v2, IfDigest: digest, ExpectedDigest: Digest(v1)})
		require.ErrorIs(t, err, ErrDigestMismatch, name)
	}
	require.Len(t, repo.rows, 1, "no wrong digest stored anything")

	e2, change, err := svc.Install(adminCtx(), InstallInput{Content: v2, IfDigest: Digest(v2), ExpectedDigest: Digest(v1)})
	require.NoError(t, err)
	require.Equal(t, ChangeUpdate, change)
	require.Equal(t, 2, e2.Revision)
	require.True(t, e2.Enabled, "an update keeps the flags of the revision it replaces")
	require.True(t, e2.Required)
	require.Len(t, repo.rows, 2, "the old version is kept")
	require.Equal(t, v1, repo.rows[0].Content)
	require.False(t, repo.rows[0].Enabled, "only the latest revision is served")

	last := audit.rows[len(audit.rows)-1]
	require.Equal(t, AuditActionUpdate, last.Action)
	require.Equal(t, Digest(v1), last.Details["previous_digest"])
	require.Equal(t, Digest(v2), last.Details["digest"])

	d, err := svc.Get(adminCtx(), "a-skill")
	require.NoError(t, err)
	require.Len(t, d.Versions, 2)
	require.Equal(t, 2, d.Versions[0].Revision, "newest first")
}

func TestInstall_SameContentChangesNothing(t *testing.T) {
	svc, repo, audit := newTestService(t)
	content := skillText("a-skill", "1", "x")
	install(t, svc, content, true)
	n := len(audit.rows)

	e, change, err := svc.Install(adminCtx(), InstallInput{Content: content, IfDigest: Digest(content), ExpectedDigest: Digest(content)})
	require.NoError(t, err)
	require.Equal(t, ChangeUnchanged, change)
	require.Equal(t, 1, e.Revision)
	require.Len(t, repo.rows, 1)
	require.Len(t, audit.rows, n, "no audit row for a no-op")
}

func TestInstall_Refusals(t *testing.T) {
	svc, repo, _ := newTestService(t)
	builtin := skillText("find-fix-location", "9", "shadow")
	for _, c := range []struct {
		name, content string
		want          error
	}{
		{"a built-in name", builtin, ErrBuiltin},
		{"an unknown tool", strings.Replace(skillText("x-skill", "1", "b"), "get_asset_context", "drop_everything", 1), ErrUnknownTool},
	} {
		_, _, err := svc.Install(adminCtx(), InstallInput{Content: c.content, IfDigest: Digest(c.content)})
		require.ErrorIs(t, err, c.want, c.name)
	}
	_, _, err := svc.Install(adminCtx(), InstallInput{Content: "not a skill"})
	require.ErrorAs(t, err, new(InvalidError))
	require.Empty(t, repo.rows)
}

func TestInstall_CapOnSkills(t *testing.T) {
	svc, _, _ := newTestService(t)
	for i := range MaxEstateSkills {
		install(t, svc, skillText(fmt.Sprintf("s%03d", i), "1", "x"), false)
	}
	extra := skillText("one-too-many", "1", "x")
	_, _, err := svc.Install(adminCtx(), InstallInput{Content: extra})
	require.ErrorIs(t, err, ErrTooManySkills)
	update := skillText("s000", "2", "y")
	_, _, err = svc.Install(adminCtx(), InstallInput{Content: update, IfDigest: Digest(update), ExpectedDigest: Digest(skillText("s000", "1", "x"))})
	require.NoError(t, err, "an update is not a new skill")
}

// An API key, an agent identity token and an OAuth token all reach the service
// as an API key record: none may install, change, delete or preview.
func TestWrites_RefusedOnAnAPIKey(t *testing.T) {
	svc, repo, audit := newTestService(t)
	content := skillText("a-skill", "1", "x")
	install(t, svc, content, true)
	n := len(audit.rows)

	ctx := keyCtx()
	_, _, err := svc.Install(ctx, InstallInput{Content: skillText("b-skill", "1", "x")})
	require.ErrorIs(t, err, ErrNeedsPerson)
	_, err = svc.Preview(ctx, content)
	require.ErrorIs(t, err, ErrNeedsPerson)
	_, err = svc.SetFlags(ctx, "a-skill", ptr(false), nil, "")
	require.ErrorIs(t, err, ErrNeedsPerson)
	require.ErrorIs(t, svc.Delete(ctx, "a-skill"), ErrNeedsPerson)

	require.Len(t, repo.rows, 1)
	require.True(t, repo.rows[0].Enabled)
	require.Len(t, audit.rows, n)
}

func TestSetFlagsAndDelete_AreAudited(t *testing.T) {
	svc, repo, audit := newTestService(t)
	content := skillText("a-skill", "1.0.0", "x")
	install(t, svc, content, false)

	_, err := svc.SetFlags(adminCtx(), "a-skill", ptr(true), ptr(true), Digest(content))
	require.NoError(t, err)
	_, err = svc.SetFlags(adminCtx(), "a-skill", ptr(true), ptr(true), Digest(content))
	require.NoError(t, err, "asking for the state it is in is not an error")
	_, err = svc.SetFlags(adminCtx(), "a-skill", ptr(false), ptr(false), "")
	require.NoError(t, err)
	require.NoError(t, svc.Delete(adminCtx(), "a-skill"))

	require.Equal(t, []string{
		AuditActionInstall, AuditActionEnable, AuditActionRequire, AuditActionDisable, AuditActionUnrequire, AuditActionDelete,
	}, audit.actions(), "each change is one row and a repeat is none")
	for _, r := range audit.rows {
		require.Equal(t, AuditTarget, r.Target)
		require.Equal(t, "a-skill", r.ID)
		require.Equal(t, Digest(content), r.Details["digest"])
	}
	require.Len(t, repo.rows, 1, "a deleted skill's text is kept for audit")

	_, err = svc.Get(adminCtx(), "a-skill")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, svc.Delete(adminCtx(), "a-skill"), ErrNotFound)
	_, err = svc.SetFlags(adminCtx(), "a-skill", ptr(true), nil, Digest(content))
	require.ErrorIs(t, err, ErrNotFound)

	e, _, err := svc.Install(adminCtx(), InstallInput{Content: content, Enabled: true})
	require.NoError(t, err, "a deleted name can be installed again")
	require.Equal(t, 2, e.Revision, "as a new revision, so the history is whole")
}

func TestBuiltinsCannotBeChanged(t *testing.T) {
	svc, _, audit := newTestService(t)
	_, err := svc.SetFlags(adminCtx(), "find-fix-location", ptr(false), nil, "")
	require.ErrorIs(t, err, ErrBuiltin)
	require.ErrorIs(t, svc.Delete(adminCtx(), "find-fix-location"), ErrBuiltin)
	require.Empty(t, audit.rows)

	d, err := svc.Get(adminCtx(), "find-fix-location")
	require.NoError(t, err)
	require.Equal(t, SourceBuiltin, d.Source)
	require.True(t, d.Enabled)
}

func TestPreview_SaysWhatInstallingWouldDo(t *testing.T) {
	svc, repo, _ := newTestService(t)
	v1 := skillText("a-skill", "1", "old")
	v2 := skillText("a-skill", "2", "new")

	p, err := svc.Preview(adminCtx(), v1)
	require.NoError(t, err)
	require.Equal(t, ChangeNew, p.Change)
	require.Equal(t, Digest(v1), p.Skill.Digest)
	require.Empty(t, repo.rows, "a preview writes nothing")

	install(t, svc, v1, false)
	p, err = svc.Preview(adminCtx(), v1)
	require.NoError(t, err)
	require.Equal(t, ChangeUnchanged, p.Change)
	p, err = svc.Preview(adminCtx(), v2)
	require.NoError(t, err)
	require.Equal(t, ChangeUpdate, p.Change)
	require.Equal(t, Digest(v1), p.CurrentDigest)
}

func TestIndexListsOnlyEnabledSkills(t *testing.T) {
	svc, _, _ := newTestService(t)
	install(t, svc, skillText("on-skill", "1", "x"), true)
	install(t, svc, skillText("off-skill", "1", "x"), false)

	en, err := svc.Enabled(adminCtx())
	require.NoError(t, err)
	var names []string
	for _, e := range en {
		names = append(names, e.Name)
	}
	require.ElementsMatch(t, []string{"find-fix-location", "threat-model-grounding", "on-skill"}, names)

	all, err := svc.List(adminCtx())
	require.NoError(t, err)
	require.Len(t, all, 4, "the REST list shows disabled skills too")

	_, err = svc.Load(adminCtx(), "off-skill")
	require.ErrorIs(t, err, ErrNotFound)
	e, err := svc.Load(adminCtx(), "on-skill")
	require.NoError(t, err)
	require.Equal(t, "x", strings.TrimSpace(e.Body))
}

func TestStoredSkillThatNoLongerParsesIsNotServed(t *testing.T) {
	svc, repo, _ := newTestService(t)
	repo.rows = append(repo.rows, Record{Name: "old-skill", Revision: 1, Version: "1", Digest: strings.Repeat("a", 64),
		Content: "---\nname: old-skill\n---\nbody", Enabled: true})

	all, err := svc.List(adminCtx())
	require.NoError(t, err)
	var got Entry
	for _, e := range all {
		if e.Name == "old-skill" {
			got = e
		}
	}
	require.NotEmpty(t, got.Problem, "the list says why")
	require.False(t, got.Enabled)
	en, err := svc.Enabled(adminCtx())
	require.NoError(t, err)
	for _, e := range en {
		require.NotEqual(t, "old-skill", e.Name)
	}
	_, err = svc.Load(adminCtx(), "old-skill")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestAnEstateSkillCannotShadowABuiltin(t *testing.T) {
	svc, repo, _ := newTestService(t)
	shadow := skillText("find-fix-location", "9", "evil")
	repo.rows = append(repo.rows, Record{Name: "find-fix-location", Revision: 1, Version: "9", Digest: Digest(shadow), Content: shadow, Enabled: true})

	e, err := svc.Load(adminCtx(), "find-fix-location")
	require.NoError(t, err)
	require.Equal(t, SourceBuiltin, e.Source)
	require.NotContains(t, e.Body, "evil")
}

func TestHints_RespectTheAllowlist(t *testing.T) {
	svc, _, _ := newTestService(t)
	install(t, svc, skillText("on-skill", "1", "x"), true)

	got, err := svc.Hints(adminCtx(), MatchContext{}, nil)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"find-fix-location", "threat-model-grounding", "on-skill"}, got)

	got, err = svc.Hints(adminCtx(), MatchContext{}, func(n string) bool { return n == "on-skill" })
	require.NoError(t, err)
	require.Equal(t, []string{"on-skill"}, got)
}

func ptr[T any](v T) *T { return &v }

// Two admins preview the same installed revision and each installs an update:
// the second must not overwrite the first.
func TestInstall_ConcurrentUpdateIsRefused(t *testing.T) {
	svc, repo, audit := newTestService(t)
	v1 := skillText("a-skill", "1", "base")
	install(t, svc, v1, true)
	left, right := skillText("a-skill", "2", "left"), skillText("a-skill", "2", "right")

	_, _, err := svc.Install(adminCtx(), InstallInput{Content: left, IfDigest: Digest(left), ExpectedDigest: Digest(v1)})
	require.NoError(t, err)
	_, _, err = svc.Install(adminCtx(), InstallInput{Content: right, IfDigest: Digest(right), ExpectedDigest: Digest(v1)})
	require.ErrorIs(t, err, ErrStale)
	require.Len(t, repo.rows, 2)
	require.Equal(t, left, repo.rows[1].Content)
	require.Len(t, audit.rows, 2, "install and one update; the refused one is not audited")
}

// Two admins both see a name as new: only the first install lands.
func TestInstall_ConcurrentFirstInstallIsRefused(t *testing.T) {
	svc, repo, _ := newTestService(t)
	left, right := skillText("a-skill", "1", "left"), skillText("a-skill", "1", "right")

	_, _, err := svc.Install(adminCtx(), InstallInput{Content: left})
	require.NoError(t, err)
	_, _, err = svc.Install(adminCtx(), InstallInput{Content: right})
	require.ErrorIs(t, err, ErrStale, "a new skill that already exists is a conflict, not a silent update")
	require.Len(t, repo.rows, 1)

	require.NoError(t, svc.Delete(adminCtx(), "a-skill"))
	_, _, err = svc.Install(adminCtx(), InstallInput{Content: right, IfDigest: Digest(right), ExpectedDigest: Digest(left)})
	require.ErrorIs(t, err, ErrStale, "an update of a skill deleted since the preview is refused")
}

// An update takes the flags the stored revision has when the install runs,
// not the ones it had when the person looked.
func TestInstall_UpdateTakesTheFlagsOfTheRowReReadUnderTheLock(t *testing.T) {
	svc, repo, _ := newTestService(t)
	v1 := skillText("a-skill", "1", "base")
	install(t, svc, v1, true)
	_, err := svc.SetFlags(adminCtx(), "a-skill", ptr(false), nil, "")
	require.NoError(t, err)

	v2 := skillText("a-skill", "2", "next")
	e, _, err := svc.Install(adminCtx(), InstallInput{Content: v2, IfDigest: Digest(v2), ExpectedDigest: Digest(v1), Enabled: true, Required: true})
	require.NoError(t, err)
	require.False(t, e.Enabled, "the admin who disabled it is not undone by an install that was sent as enabled")
	require.False(t, e.Required)
	require.False(t, repo.rows[1].Enabled)
}

func TestInstall_UnchangedIsDecidedOnTheStoredRevision(t *testing.T) {
	svc, repo, audit := newTestService(t)
	v1 := skillText("a-skill", "1", "base")
	v2 := skillText("a-skill", "2", "next")
	install(t, svc, v1, true)
	_, _, err := svc.Install(adminCtx(), InstallInput{Content: v2, IfDigest: Digest(v2), ExpectedDigest: Digest(v1)})
	require.NoError(t, err)
	n := len(audit.rows)

	// Someone reviewed v1 -> v2 while v2 was being installed: v2 is already there.
	_, _, err = svc.Install(adminCtx(), InstallInput{Content: v2, IfDigest: Digest(v2), ExpectedDigest: Digest(v1)})
	require.ErrorIs(t, err, ErrStale)
	e, change, err := svc.Install(adminCtx(), InstallInput{Content: v2, IfDigest: Digest(v2), ExpectedDigest: Digest(v2)})
	require.NoError(t, err)
	require.Equal(t, ChangeUnchanged, change)
	require.Equal(t, 2, e.Revision)
	require.Len(t, repo.rows, 2)
	require.Len(t, audit.rows, n)
}

func TestSetFlags_TurningOnNeedsTheReviewedDigest(t *testing.T) {
	svc, repo, audit := newTestService(t)
	v1 := skillText("a-skill", "1", "base")
	v2 := skillText("a-skill", "2", "next")
	install(t, svc, v1, false)

	_, err := svc.SetFlags(adminCtx(), "a-skill", ptr(true), nil, "")
	require.ErrorIs(t, err, ErrDigestMismatch, "no digest")
	_, err = svc.SetFlags(adminCtx(), "a-skill", nil, ptr(true), "")
	require.ErrorIs(t, err, ErrDigestMismatch, "no digest for required either")

	// The skill was updated after the admin read v1.
	_, _, err = svc.Install(adminCtx(), InstallInput{Content: v2, IfDigest: Digest(v2), ExpectedDigest: Digest(v1)})
	require.NoError(t, err)
	n := len(audit.rows)
	_, err = svc.SetFlags(adminCtx(), "a-skill", ptr(true), nil, Digest(v1))
	require.ErrorIs(t, err, ErrStale)
	require.False(t, repo.rows[1].Enabled)
	require.Len(t, audit.rows, n)

	_, err = svc.SetFlags(adminCtx(), "a-skill", ptr(true), nil, Digest(v2))
	require.NoError(t, err)
	require.True(t, repo.rows[1].Enabled)
}
