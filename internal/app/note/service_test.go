package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

var testNow = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

// fakeRepo is an in-memory Repo that enforces the same contract as PGRepo, with
// one exception: it returns every proposal whoever asks, in every listing, where PGRepo returns a
// proposal only to its proposer. That keeps the service's own filter under test.
type fakeRepo struct {
	rows      map[string]Note
	checks    map[string]AnchorCheck
	seq       int
	listErr   error
	claimsErr error
	checksErr error
	saveErr   error
	searchErr error
	citeErr   error

	tombstones map[string]Tombstone
	ignored    []string
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{rows: map[string]Note{}, checks: map[string]AnchorCheck{}}
}

func (f *fakeRepo) InsertIfRoom(_ context.Context, n Note, now time.Time, caps Caps) (Note, error) {
	var perSubject, agents, claims, proposals, byCredential int
	for _, r := range f.rows {
		if r.Expired(now) {
			continue
		}
		proposal := r.IsClaim() && r.Status == StatusProposed
		switch {
		case proposal:
			proposals++
			if r.Proposer.CredentialID == n.Proposer.CredentialID {
				byCredential++
			}
		case r.IsClaim():
			claims++
		case r.AuthorKind == AuthorAgent:
			agents++
		}
		if r.SubjectKind == n.SubjectKind && r.SubjectID == n.SubjectID && sameCapKind(r, n) &&
			(!proposal || r.Proposer.CredentialID == n.Proposer.CredentialID) {
			perSubject++
		}
	}
	switch {
	case n.IsClaim() && n.Status == StatusProposed:
		if proposals >= caps.Proposals || byCredential >= caps.CredentialProposals || perSubject >= caps.PerSubjectProposals {
			return Note{}, ErrTooManyProposals
		}
	case n.IsClaim():
		if claims >= caps.Claims || perSubject >= caps.PerSubjectClaims {
			return Note{}, ErrTooManyClaims
		}
	case n.AuthorKind == AuthorAgent && agents >= caps.AgentNotes:
		return Note{}, ErrTooManyAgentNotes
	case perSubject >= caps.PerSubject:
		return Note{}, ErrTooManyNotes
	}
	f.seq++
	n.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", f.seq)
	n.CreatedAt = now.Add(time.Duration(f.seq) * time.Second)
	f.rows[n.ID] = n
	return n, nil
}

// sameCapKind reports whether two rows are counted against the same per-subject cap.
func sameCapKind(a, b Note) bool {
	kind := func(n Note) int {
		switch {
		case n.IsClaim() && n.Status == StatusProposed:
			return 2
		case n.IsClaim():
			return 1
		}
		return 0
	}
	return kind(a) == kind(b)
}

func (f *fakeRepo) ListProposed(_ context.Context, now time.Time, limit int, fromFile bool) ([]Note, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []Note
	for _, r := range f.rows {
		if r.IsClaim() && r.Status == StatusProposed && !r.Expired(now) && (r.Origin != "") == fromFile {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeRepo) AddCitation(_ context.Context, id, credential string) error {
	if f.citeErr != nil {
		return f.citeErr
	}
	n, ok := f.rows[id]
	if ok && n.Proposer.CredentialID != credential && !slices.Contains(n.Citations, credential) && len(n.Citations) < MaxCitations {
		n.Citations = append(slices.Clone(n.Citations), credential)
		f.rows[id] = n
	}
	return nil
}

func (f *fakeRepo) SetOutcomeVerified(_ context.Context, id string, fixedAt, verifyBy, now time.Time) error {
	n, ok := f.rows[id]
	if !ok || n.Status != StatusConfirmed || n.Expired(now) || !fixedAt.After(n.VerifiedByOutcomeAt) {
		return nil
	}
	n.VerifiedByOutcomeAt, n.VerifyBy = fixedAt, verifyBy
	f.rows[id] = n
	return nil
}

func (f *fakeRepo) ListActive(_ context.Context, kind, id string, now time.Time) ([]Note, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []Note
	for _, r := range f.rows {
		if r.SubjectKind == kind && r.SubjectID == id && !r.Expired(now) && !r.IsClaim() {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (f *fakeRepo) ListByRelation(_ context.Context, relation, kind, id string, now time.Time, limit int) ([]Note, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []Note
	for _, r := range f.rows {
		rel := r.Relation
		if rel == "" {
			rel = RelationNote
		}
		if rel == relation && (kind == "" || r.SubjectKind == kind) && (id == "" || r.SubjectID == id) && !r.Expired(now) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeRepo) ListRelationPage(ctx context.Context, relation, kind, id string, now time.Time, after *PageCursor, limit int) ([]Note, error) {
	rows, err := f.ListByRelation(ctx, relation, kind, id, now, len(f.rows)+1)
	if err != nil {
		return nil, err
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].CreatedAt.Equal(rows[j].CreatedAt) {
			return rows[i].ID > rows[j].ID
		}
		return rows[i].CreatedAt.After(rows[j].CreatedAt)
	})
	var out []Note
	for _, row := range rows {
		if after != nil && (row.CreatedAt.After(after.CreatedAt) || (row.CreatedAt.Equal(after.CreatedAt) && row.ID >= after.ID)) {
			continue
		}
		out = append(out, row)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// SearchClaims filters like the Postgres query, with every word of the text
// contained in the value standing in for full text search; newest first.
func (f *fakeRepo) SearchClaims(_ context.Context, flt ClaimFilter, now time.Time, limit int) ([]Note, error) {
	if f.searchErr != nil {
		return nil, f.searchErr
	}
	var out []Note
	for _, r := range f.rows {
		switch {
		case !r.IsClaim() || r.Expired(now):
		case len(flt.Relations) > 0 && !slices.Contains(flt.Relations, r.Relation):
		case len(flt.SubjectKinds) > 0 && !slices.Contains(flt.SubjectKinds, r.SubjectKind):
		case flt.SubjectID != "" && r.SubjectID != flt.SubjectID:
		case flt.Scoped && !scopedAdmits(flt, r):
		case !containsWords(string(r.Value), flt.Text):
		default:
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// scopedAdmits is the Postgres predicate for a caller limited to some accounts.
func scopedAdmits(f ClaimFilter, n Note) bool {
	if n.Status != StatusProposed && !slices.ContainsFunc(n.Audience, func(a string) bool { return slices.Contains(f.AudienceAny, a) }) {
		return false
	}
	return n.SubjectKind != SubjectAccount || slices.Contains(f.ScopeAccounts, n.SubjectID)
}

func containsWords(value, text string) bool {
	for _, w := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if !strings.Contains(strings.ToLower(value), w) {
			return false
		}
	}
	return true
}

func (f *fakeRepo) ListClaims(_ context.Context, subjects []Subject, now time.Time, _ string) ([]Note, error) {
	if f.claimsErr != nil {
		return nil, f.claimsErr
	}
	var out []Note
	for _, r := range f.rows {
		for _, s := range subjects {
			if r.IsClaim() && !r.Expired(now) && r.SubjectKind == s.Kind && r.SubjectID == s.ID {
				out = append(out, r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeRepo) ListClaimsPage(_ context.Context, kind, id string, now time.Time, after *PageCursor, limit int) ([]Note, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []Note
	for _, r := range f.rows {
		if r.IsClaim() && !r.Expired(now) && (kind == "" || r.SubjectKind == kind) && (id == "" || r.SubjectID == id) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	if after != nil {
		var rest []Note
		for _, r := range out {
			if r.CreatedAt.Before(after.CreatedAt) || (r.CreatedAt.Equal(after.CreatedAt) && r.ID < after.ID) {
				rest = append(rest, r)
			}
		}
		out = rest
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ListRecheckClaims orders like PGRepo: never checked first, then oldest check.
func (f *fakeRepo) ListRecheckClaims(_ context.Context, runStarted, now time.Time, limit int) ([]Note, error) {
	var out []Note
	for _, r := range f.rows {
		if c, ok := f.checks[r.ID]; NeedsCheck(r) && !r.Expired(now) && (!ok || c.CheckedAt.Before(runStarted)) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ci, iok := f.checks[out[i].ID]
		cj, jok := f.checks[out[j].ID]
		switch {
		case iok != jok:
			return !iok
		case iok && !ci.CheckedAt.Equal(cj.CheckedAt):
			return ci.CheckedAt.Before(cj.CheckedAt)
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeRepo) Checks(_ context.Context, ids []string) (map[string]AnchorCheck, error) {
	if f.checksErr != nil {
		return nil, f.checksErr
	}
	out := map[string]AnchorCheck{}
	for _, id := range ids {
		if c, ok := f.checks[id]; ok {
			out[id] = c
		}
	}
	return out, nil
}

func (f *fakeRepo) SaveCheck(_ context.Context, c AnchorCheck) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.checks[c.NoteID] = c
	return nil
}

func (f *fakeRepo) Get(_ context.Context, id string) (Note, error) {
	n, ok := f.rows[id]
	if !ok {
		return Note{}, ErrNotFound
	}
	return n, nil
}

func (f *fakeRepo) Confirm(_ context.Context, cur Note, by, ifHash string, now time.Time, caps Caps, audience []string, newHash string) (Note, error) {
	n, ok := f.rows[cur.ID]
	if !ok || n.Expired(now) || n.Status != StatusProposed || n.ContentHash != ifHash {
		return Note{}, ErrNotFound
	}
	if n.IsClaim() {
		claims, onSubject := 0, 0
		for _, r := range f.rows {
			if r.IsClaim() && r.Status == StatusConfirmed && r.Origin == "" && !r.Expired(now) {
				claims++
				if r.SubjectKind == n.SubjectKind && r.SubjectID == n.SubjectID {
					onSubject++
				}
			}
		}
		if claims >= caps.Claims || onSubject >= caps.PerSubjectClaims {
			return Note{}, ErrTooManyClaims
		}
	}
	n.Status, n.ConfirmedBy, n.ConfirmedAt = StatusConfirmed, by, now
	if audience != nil {
		n.Audience = audience
	}
	if newHash != "" {
		n.ContentHash = newHash
	}
	f.rows[cur.ID] = n
	return n, nil
}

func (f *fakeRepo) DeleteExpired(_ context.Context, now time.Time) (int64, error) {
	var n int64
	for id, r := range f.rows {
		if r.Expired(now) {
			delete(f.rows, id)
			n++
		}
	}
	return n, nil
}

func (f *fakeRepo) Delete(_ context.Context, id string) error {
	if _, ok := f.rows[id]; !ok {
		return ErrNotFound
	}
	delete(f.rows, id)
	return nil
}

type fakeAuditor struct {
	events []AuditEvent
	err    error
}

func (f *fakeAuditor) RecordAudit(_ context.Context, e AuditEvent) error {
	f.events = append(f.events, e)
	return f.err
}

func clockedService(repo Repo) (*Service, *fakeAuditor) {
	audit := &fakeAuditor{}
	svc := NewService(repo).WithAudit(audit)
	svc.now = func() time.Time { return testNow }
	return svc, audit
}

func keyCtx() context.Context {
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "admin@b.example", Role: auth.RoleAdmin})
	return auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: "k1", UserID: "u1", Scope: "admin"})
}

func newReq(body string, expiry time.Duration) NewNote {
	return NewNote{SubjectKind: SubjectAsset, SubjectID: "a-1", Body: body, Author: "alice@example.com", ExpiresAt: testNow.Add(expiry)}
}

func TestAdd_BodyBounds(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantErr error
		want    string
	}{
		{"empty", "", ErrEmptyBody, ""},
		{"whitespace only", " \n\t ", ErrEmptyBody, ""},
		{"one character", "x", nil, "x"},
		{"trimmed", "  public on purpose \n", nil, "public on purpose"},
		{"exactly the limit", strings.Repeat("é", MaxBodyRunes), nil, strings.Repeat("é", MaxBodyRunes)},
		{"one over the limit", strings.Repeat("é", MaxBodyRunes+1), ErrBodyTooLong, ""},
		{"NUL byte", "a\x00b", ErrInvalidText, ""},
		{"invalid UTF-8", "a\xffb", ErrInvalidText, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := clockedService(newFakeRepo())
			n, err := svc.Add(context.Background(), newReq(tc.body, 10*day))
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, n.Body)
		})
	}
}

func TestAdd_SubjectValidation(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	req := newReq("ok", 10*day)

	req.SubjectKind = "connector"
	_, err := svc.Add(context.Background(), req)
	require.ErrorIs(t, err, ErrInvalidSubjectKind)

	req.SubjectKind, req.SubjectID = SubjectFinding, "  "
	_, err = svc.Add(context.Background(), req)
	require.ErrorIs(t, err, ErrMissingSubjectID)
}

func TestAdd_SubjectIDBounds(t *testing.T) {
	cases := []struct {
		name    string
		id      string
		wantErr error
	}{
		{"exactly the limit", strings.Repeat("a", MaxSubjectIDBytes), nil},
		{"one byte over", strings.Repeat("a", MaxSubjectIDBytes+1), ErrSubjectIDTooLong},
		{"multibyte over by bytes", strings.Repeat("é", MaxSubjectIDBytes/2+1), ErrSubjectIDTooLong},
		{"NUL byte", "a\x00b", ErrInvalidText},
		{"invalid UTF-8", "a\xffb", ErrInvalidText},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := clockedService(newFakeRepo())
			req := newReq("ok", 10*day)
			req.SubjectID = tc.id
			_, err := svc.Add(context.Background(), req)
			require.ErrorIs(t, err, tc.wantErr)
			_, err = svc.ForSubject(context.Background(), SubjectAsset, tc.id)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestAdd_ExpiryBounds(t *testing.T) {
	cases := []struct {
		name    string
		ctx     context.Context
		expiry  time.Duration
		zero    bool
		wantErr error
	}{
		{"person: missing", context.Background(), 0, true, ErrMissingExpiry},
		{"person: now", context.Background(), 0, false, ErrExpiryInPast},
		{"person: past", context.Background(), -day, false, ErrExpiryInPast},
		{"person: one second out", context.Background(), time.Second, false, nil},
		{"person: 365 days", context.Background(), 365 * day, false, nil},
		{"person: 366 days is inside the picker grace", context.Background(), 366 * day, false, nil},
		{"person: 367 days", context.Background(), 367 * day, false, ErrExpiryTooFar},
		{"person may go past 30 days", context.Background(), 90 * day, false, nil},
		{"api key: 30 days", keyCtx(), 30 * day, false, nil},
		{"api key: 32 days", keyCtx(), 32 * day, false, ErrAgentExpiryTooFar},
		{"api key: 90 days", keyCtx(), 90 * day, false, ErrAgentExpiryTooFar},
		{"api key: past", keyCtx(), -day, false, ErrExpiryInPast},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := clockedService(newFakeRepo())
			req := newReq("body", tc.expiry)
			if tc.zero {
				req.ExpiresAt = time.Time{}
			}
			_, err := svc.Add(tc.ctx, req)
			if tc.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestAdd_AgentExpiryCapIsEnforcedForTheMCPFlag(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	req := newReq("body", 90*day)
	req.Agent = true
	_, err := svc.Add(context.Background(), req)
	require.ErrorIs(t, err, ErrAgentExpiryTooFar)
}

func TestAdd_PersonIsConfirmed_AgentIsProposed(t *testing.T) {
	t.Run("person on a session", func(t *testing.T) {
		svc, _ := clockedService(newFakeRepo())
		n, err := svc.Add(context.Background(), newReq("owned by data", 10*day))
		require.NoError(t, err)
		require.Equal(t, AuthorPerson, n.AuthorKind)
		require.Equal(t, StatusConfirmed, n.Status)
	})
	t.Run("API key", func(t *testing.T) {
		svc, _ := clockedService(newFakeRepo())
		n, err := svc.Add(keyCtx(), newReq("owned by data", 10*day))
		require.NoError(t, err)
		require.Equal(t, AuthorAgent, n.AuthorKind)
		require.Equal(t, StatusProposed, n.Status)
	})
	t.Run("agent flag on a session", func(t *testing.T) {
		svc, _ := clockedService(newFakeRepo())
		req := newReq("owned by data", 10*day)
		req.Agent = true
		n, err := svc.Add(context.Background(), req)
		require.NoError(t, err)
		require.Equal(t, AuthorAgent, n.AuthorKind)
		require.Equal(t, StatusProposed, n.Status)
	})
}

func TestAdd_CapsUnexpiredNotesPerSubject(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	ctx := context.Background()

	for i := 0; i < MaxActivePerSubject; i++ {
		_, err := svc.Add(ctx, newReq(fmt.Sprintf("note %d", i), 10*day))
		require.NoError(t, err)
	}
	_, err := svc.Add(ctx, newReq("one too many", 10*day))
	require.ErrorIs(t, err, ErrTooManyNotes)

	other := newReq("other subject", 10*day)
	other.SubjectID = "a-2"
	_, err = svc.Add(ctx, other)
	require.NoError(t, err, "the cap is per subject")

	// An expired note frees its place.
	for id, n := range repo.rows {
		if n.SubjectID == "a-1" {
			n.ExpiresAt = testNow.Add(-time.Hour)
			repo.rows[id] = n
			break
		}
	}
	_, err = svc.Add(ctx, newReq("fits now", 10*day))
	require.NoError(t, err)
}

// Agent notes are capped across subjects, so a key cannot spread notes over
// any number of subject ids; a person's notes do not count and are not capped.
func TestAdd_AgentNoteGlobalCap(t *testing.T) {
	repo := newFakeRepo()
	for i := 0; i < MaxActiveAgentNotes; i++ {
		id := fmt.Sprintf("00000000-0000-0000-0001-%012d", i)
		repo.rows[id] = Note{ID: id, SubjectKind: SubjectAsset, SubjectID: fmt.Sprintf("s-%d", i),
			AuthorKind: AuthorAgent, Status: StatusProposed, ExpiresAt: testNow.Add(day)}
	}
	svc, audit := clockedService(repo)

	agent := newReq("one more", 10*day)
	agent.SubjectID = "fresh-subject"
	_, err := svc.Add(keyCtx(), agent)
	require.ErrorIs(t, err, ErrTooManyAgentNotes)
	agent.Agent = true
	_, err = svc.Add(context.Background(), agent)
	require.ErrorIs(t, err, ErrTooManyAgentNotes, "the MCP flag counts as an agent too")
	require.Empty(t, audit.events)

	person, err := svc.Add(context.Background(), newReq("a person's note", 10*day))
	require.NoError(t, err)
	require.Equal(t, AuthorPerson, person.AuthorKind)

	// An expired agent note frees its place.
	repo.rows["00000000-0000-0000-0001-000000000000"] = Note{ID: "00000000-0000-0000-0001-000000000000",
		AuthorKind: AuthorAgent, ExpiresAt: testNow.Add(-time.Hour)}
	_, err = svc.Add(keyCtx(), agent)
	require.NoError(t, err)
}

// PurgeExpired deletes expired notes and keeps the rest.
func TestPurgeExpired_DeletesOnlyExpiredNotes(t *testing.T) {
	repo := newFakeRepo()
	svc, audit := clockedService(repo)
	keep, err := svc.Add(context.Background(), newReq("keep", 10*day))
	require.NoError(t, err)
	gone, err := svc.Add(context.Background(), newReq("gone", 10*day))
	require.NoError(t, err)
	n := repo.rows[gone.ID]
	n.ExpiresAt = testNow
	repo.rows[gone.ID] = n
	audit.events = nil

	purged, err := svc.PurgeExpired(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, purged)
	require.Contains(t, repo.rows, keep.ID)
	require.NotContains(t, repo.rows, gone.ID)
	require.Empty(t, audit.events)
}

func TestForSubject_NewestFirstAndSkipsExpired(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	ctx := context.Background()

	first, err := svc.Add(ctx, newReq("first", 10*day))
	require.NoError(t, err)
	stale, err := svc.Add(ctx, newReq("stale", 10*day))
	require.NoError(t, err)
	third, err := svc.Add(ctx, newReq("third", 10*day))
	require.NoError(t, err)
	stale.ExpiresAt = testNow.Add(-time.Second)
	repo.rows[stale.ID] = stale

	got, err := svc.ForSubject(ctx, SubjectAsset, "a-1")
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, third.ID, got[0].ID)
	require.Equal(t, first.ID, got[1].ID)

	none, err := svc.ForSubject(ctx, SubjectFinding, "a-1")
	require.NoError(t, err)
	require.Empty(t, none, "kind is part of the subject")
}

func TestForSubject_ErrorsAreNotEmptyLists(t *testing.T) {
	repo := newFakeRepo()
	repo.listErr = errors.New("pg down")
	svc, _ := clockedService(repo)

	got, err := svc.ForSubject(context.Background(), SubjectAsset, "a-1")
	require.Error(t, err)
	require.Nil(t, got)

	_, err = svc.ForSubject(context.Background(), "nope", "a-1")
	require.ErrorIs(t, err, ErrInvalidSubjectKind)
	_, err = svc.ForSubject(context.Background(), SubjectAsset, "")
	require.ErrorIs(t, err, ErrMissingSubjectID)
}

func TestConfirm(t *testing.T) {
	setup := func(t *testing.T) (*Service, *fakeRepo, *fakeAuditor, Note) {
		repo := newFakeRepo()
		svc, audit := clockedService(repo)
		n, err := svc.Add(keyCtx(), newReq("proposed", 10*day))
		require.NoError(t, err)
		audit.events = nil
		return svc, repo, audit, n
	}

	t.Run("proposed becomes confirmed without extending expiry", func(t *testing.T) {
		svc, _, audit, n := setup(t)
		got, err := svc.Confirm(context.Background(), n.ID, "boss@example.com", "")
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, "boss@example.com", got.ConfirmedBy)
		require.Equal(t, testNow, got.ConfirmedAt)
		require.Equal(t, n.ExpiresAt, got.ExpiresAt)
		require.Equal(t, AuthorAgent, got.AuthorKind, "confirming does not change who wrote it")
		require.Len(t, audit.events, 1)
		require.Equal(t, AuditActionConfirm, audit.events[0].Action)
	})
	t.Run("already confirmed is a no-op", func(t *testing.T) {
		svc, _, audit, n := setup(t)
		_, err := svc.Confirm(context.Background(), n.ID, "boss@example.com", "")
		require.NoError(t, err)
		got, err := svc.Confirm(context.Background(), n.ID, "other@example.com", "")
		require.NoError(t, err)
		require.Equal(t, "boss@example.com", got.ConfirmedBy)
		require.Len(t, audit.events, 1)
	})
	t.Run("losing the race to another confirmation returns the winner unchanged", func(t *testing.T) {
		svc, repo, audit, n := setup(t)
		svc.repo = confirmedFirstRepo{fakeRepo: repo, id: n.ID, by: "first@example.com"}
		got, err := svc.Confirm(context.Background(), n.ID, "second@example.com", "")
		require.NoError(t, err)
		require.Equal(t, "first@example.com", got.ConfirmedBy)
		require.Equal(t, "first@example.com", repo.rows[n.ID].ConfirmedBy)
		require.Empty(t, audit.events, "the loser records no confirmation")
	})
	t.Run("losing the race to a delete is not found", func(t *testing.T) {
		svc, repo, audit, n := setup(t)
		svc.repo = confirmedFirstRepo{fakeRepo: repo, id: n.ID, remove: true}
		_, err := svc.Confirm(context.Background(), n.ID, "second@example.com", "")
		require.ErrorIs(t, err, ErrNotFound)
		require.Empty(t, audit.events)
	})
	t.Run("an API key may not confirm", func(t *testing.T) {
		svc, repo, _, n := setup(t)
		_, err := svc.Confirm(keyCtx(), n.ID, "agent", "")
		require.ErrorIs(t, err, ErrNeedsPerson)
		require.Equal(t, StatusProposed, repo.rows[n.ID].Status)
	})
	t.Run("expired", func(t *testing.T) {
		svc, repo, _, n := setup(t)
		n.ExpiresAt = testNow.Add(-time.Second)
		repo.rows[n.ID] = n
		_, err := svc.Confirm(context.Background(), n.ID, "boss@example.com", "")
		require.ErrorIs(t, err, ErrNotFound)
	})
	t.Run("unknown and malformed ids", func(t *testing.T) {
		svc, _, _, _ := setup(t)
		_, err := svc.Confirm(context.Background(), "00000000-0000-0000-0000-999999999999", "x", "")
		require.ErrorIs(t, err, ErrNotFound)
		_, err = svc.Confirm(context.Background(), "not-a-uuid", "x", "")
		require.ErrorIs(t, err, ErrNotFound)
	})
}

// confirmedFirstRepo changes the note just before Confirm runs, as a concurrent
// request would: another person confirms it, or it is deleted.
type confirmedFirstRepo struct {
	*fakeRepo
	id     string
	by     string
	remove bool
}

func (r confirmedFirstRepo) Confirm(ctx context.Context, cur Note, by, ifHash string, now time.Time, caps Caps, audience []string, newHash string) (Note, error) {
	if r.remove {
		delete(r.rows, r.id)
	} else if _, err := r.fakeRepo.Confirm(ctx, cur, r.by, ifHash, now, caps, audience, newHash); err != nil {
		return Note{}, err
	}
	return r.fakeRepo.Confirm(ctx, cur, by, ifHash, now, caps, audience, newHash)
}

func TestDelete(t *testing.T) {
	repo := newFakeRepo()
	svc, audit := clockedService(repo)
	n, err := svc.Add(context.Background(), newReq("gone soon", 10*day))
	require.NoError(t, err)
	audit.events = nil

	require.NoError(t, svc.Delete(context.Background(), n.ID, "boss@example.com"))
	require.Empty(t, repo.rows)
	require.Len(t, audit.events, 1)
	require.Equal(t, AuditActionDelete, audit.events[0].Action)

	require.ErrorIs(t, svc.Delete(context.Background(), n.ID, "boss@example.com"), ErrNotFound)
	require.ErrorIs(t, svc.Delete(context.Background(), "not-a-uuid", "boss@example.com"), ErrNotFound)
	require.Len(t, audit.events, 1, "a failed delete leaves no audit row")
}

// Delete refuses an API key in the service, as Confirm does, so an agent
// cannot remove a person's note even through a route that forgets the
// session check.
func TestDelete_APIKeyNeedsPerson(t *testing.T) {
	repo := newFakeRepo()
	svc, audit := clockedService(repo)
	n, err := svc.Add(context.Background(), newReq("a person's note", 10*day))
	require.NoError(t, err)
	audit.events = nil

	require.ErrorIs(t, svc.Delete(keyCtx(), n.ID, "agent"), ErrNeedsPerson)
	require.Contains(t, repo.rows, n.ID)
	require.Empty(t, audit.events)
}

func TestAudit_AddConfirmDeleteEachRecordAnEvent(t *testing.T) {
	repo := newFakeRepo()
	svc, audit := clockedService(repo)
	ctx := context.Background()

	n, err := svc.Add(keyCtx(), newReq("secret-free text", 10*day))
	require.NoError(t, err)
	_, err = svc.Confirm(ctx, n.ID, "boss@example.com", "")
	require.NoError(t, err)
	require.NoError(t, svc.Delete(ctx, n.ID, "boss@example.com"))

	require.Len(t, audit.events, 3)
	for i, want := range []string{AuditActionAdd, AuditActionConfirm, AuditActionDelete} {
		e := audit.events[i]
		require.Equal(t, want, e.Action)
		require.Equal(t, SubjectAsset, e.TargetType)
		require.Equal(t, "a-1", e.TargetID)
		var d map[string]any
		require.NoError(t, json.Unmarshal([]byte(e.Details), &d))
		require.Equal(t, n.ID, d["note_id"])
	}
	require.Equal(t, "alice@example.com", audit.events[0].Actor)
	require.Equal(t, "boss@example.com", audit.events[1].Actor)
	require.NotContains(t, audit.events[0].Details, "secret-free text", "the add row does not carry the body")
	require.NotContains(t, audit.events[1].Details, "secret-free text", "the confirm row does not carry the body")
	require.Contains(t, audit.events[2].Details, "secret-free text", "a deleted note stays reconstructable from the trail")
}

func TestAudit_FailureDoesNotFailTheWrite(t *testing.T) {
	repo := newFakeRepo()
	svc, audit := clockedService(repo)
	audit.err = errors.New("clickhouse down")

	_, err := svc.Add(context.Background(), newReq("body", 10*day))
	require.NoError(t, err)
	require.Len(t, repo.rows, 1)
}

func TestAudit_BlankActorIsRecordedAsUnknown(t *testing.T) {
	svc, audit := clockedService(newFakeRepo())
	req := newReq("body", 10*day)
	req.Author = ""
	_, err := svc.Add(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, AuditActorUnknown, audit.events[0].Actor)
}

// Two agent identities of one owner write as the same person; the audit row
// must say which credential did it.
func TestAdd_AuditRowNamesTheMachineCredential(t *testing.T) {
	svc, audit := clockedService(newFakeRepo())
	ctx := auth.ContextWithAPIKey(keyCtx(), auth.APIKeyRecord{ID: "tok-9", AgentIdentityID: "ident-3", Scope: "admin"})
	_, err := svc.Add(ctx, NewNote{SubjectKind: SubjectAsset, SubjectID: "a-1", Body: "b", Author: "mcp:a@b.example", Agent: true, ExpiresAt: testNow.Add(time.Hour)})
	require.NoError(t, err)
	require.Len(t, audit.events, 1)
	var d map[string]any
	require.NoError(t, json.Unmarshal([]byte(audit.events[0].Details), &d))
	require.Equal(t, "tok-9", d["api_key_id"])
	require.Equal(t, "ident-3", d["agent_identity_id"])

	_, err = svc.Add(auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Role: auth.RoleAdmin}), NewNote{
		SubjectKind: SubjectAsset, SubjectID: "a-1", Body: "b", Author: "alice@example.com", ExpiresAt: testNow.Add(time.Hour)})
	require.NoError(t, err)
	d = nil
	require.NoError(t, json.Unmarshal([]byte(audit.events[1].Details), &d))
	require.NotContains(t, d, "api_key_id", "a session's row is unchanged")
}

func (f *fakeRepo) ListDeclared(_ context.Context, now time.Time, limit int) ([]Note, error) {
	var out []Note
	for _, r := range f.rows {
		if r.IsClaim() && r.Status == StatusConfirmed && r.Origin == "" && !r.Expired(now) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.SubjectKind+"\x00"+a.SubjectID+"\x00"+a.Relation+"\x00"+a.ID < b.SubjectKind+"\x00"+b.SubjectID+"\x00"+b.Relation+"\x00"+b.ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeRepo) ListSynced(_ context.Context, repo string) ([]Note, error) {
	var out []Note
	for _, r := range f.rows {
		if r.Origin != "" && r.OriginRef == repo {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeRepo) ListSyncedRepos(context.Context) ([]SyncedRepo, error) {
	var out []SyncedRepo
	for _, r := range f.rows {
		if r.Origin != "" && !slices.ContainsFunc(out, func(s SyncedRepo) bool { return s.Ref == r.OriginRef }) {
			out = append(out, SyncedRepo{Ref: r.OriginRef, Name: r.OriginName, ID: r.OriginRefID})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out, nil
}

func (f *fakeRepo) AddTombstone(_ context.Context, t Tombstone) error {
	if f.tombstones == nil {
		f.tombstones = map[string]Tombstone{}
	}
	f.tombstones[t.OriginRef+"|"+t.SyncKey] = t
	return nil
}

func (f *fakeRepo) ListTombstones(_ context.Context, repo string) ([]Tombstone, error) {
	var out []Tombstone
	for _, t := range f.tombstones {
		if t.OriginRef == repo {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeRepo) DeleteTombstones(_ context.Context, repo string, keys []string) error {
	for k, t := range f.tombstones {
		if t.OriginRef == repo && (keys == nil || slices.Contains(keys, t.SyncKey)) {
			delete(f.tombstones, k)
		}
	}
	return nil
}

func (f *fakeRepo) SetIgnored(_ context.Context, repo, _ string, ignored bool) error {
	if ignored && !slices.Contains(f.ignored, repo) {
		f.ignored = append(f.ignored, repo)
	}
	if !ignored {
		f.ignored = slices.DeleteFunc(f.ignored, func(r string) bool { return r == repo })
	}
	return nil
}

func (f *fakeRepo) ListIgnored(context.Context) ([]string, error) { return f.ignored, nil }

func (f *fakeRepo) InsertSynced(_ context.Context, n Note) (Note, error) {
	f.seq++
	n.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", f.seq)
	n.CreatedAt = testNow
	f.rows[n.ID] = n
	return n, nil
}

func (f *fakeRepo) RenewSynced(_ context.Context, id, anchor string, expiresAt time.Time, follow bool, audience []string, hash string) error {
	n := f.rows[id]
	n.Anchor, n.ExpiresAt, n.VerifyBy, n.SourceUnreadAt = anchor, expiresAt, expiresAt, time.Time{}
	if follow {
		n.Audience, n.ContentHash = audience, hash
	}
	f.rows[id] = n
	return nil
}

func (f *fakeRepo) DeleteSynced(_ context.Context, ids []string) (int64, error) {
	var n int64
	for _, id := range ids {
		if _, ok := f.rows[id]; ok {
			delete(f.rows, id)
			n++
		}
	}
	return n, nil
}

func (f *fakeRepo) MarkSyncedUnread(_ context.Context, repo string, now time.Time) (int64, error) {
	var n int64
	for id, r := range f.rows {
		if r.Origin != "" && r.OriginRef == repo && r.SourceUnreadAt.IsZero() {
			r.SourceUnreadAt = now
			f.rows[id] = r
			n++
		}
	}
	return n, nil
}
