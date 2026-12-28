package note

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClaimsAreCountedApartFromNotes(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	ctx := context.Background()
	for i := range MaxActivePerSubject {
		_, err := svc.Add(ctx, newReq(fmt.Sprintf("note %d", i), 10*day))
		require.NoError(t, err)
	}
	_, err := svc.Add(ctx, newReq("one too many", 10*day))
	require.ErrorIs(t, err, ErrTooManyNotes)

	for i := range MaxActiveClaimsPerSubject {
		_, err := svc.Add(ctx, claimReq(RelationRunbook, SubjectAsset, "a-1", fmt.Sprintf(`{"url":"https://a.example.com/%d"}`, i)))
		require.NoError(t, err, "a full subject of notes leaves room for claims")
	}
	_, err = svc.Add(ctx, claimReq(RelationRunbook, SubjectAsset, "a-1", `{"url":"https://a.example.com/x"}`))
	require.ErrorIs(t, err, ErrTooManyClaims)

	notes, err := svc.ForSubject(ctx, SubjectAsset, "a-1")
	require.NoError(t, err)
	require.Len(t, notes, MaxActivePerSubject)
}

func TestClaimTotalCap(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	caps := DefaultCaps()
	for i := range caps.Claims {
		id := fmt.Sprintf("00000000-0000-0000-0001-%012d", i)
		repo.rows[id] = Note{ID: id, SubjectKind: SubjectAsset, SubjectID: fmt.Sprintf("a-%d", i), Relation: RelationRunbook, ExpiresAt: testNow.Add(day)}
	}
	_, err := svc.Add(context.Background(), claimReq(RelationRunbook, SubjectAsset, "fresh", `{"url":"https://a.example.com"}`))
	require.ErrorIs(t, err, ErrTooManyClaims)
	_, err = svc.Add(context.Background(), newReq("a note is not a claim", day))
	require.NoError(t, err)
}

func TestAddAuditsEverythingNeededToReconstructAClaim(t *testing.T) {
	repo := newFakeRepo()
	svc, audit := clockedService(repo)
	req := claimReq(RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`)
	req.Audience = []string{"222", "111"}
	n, err := svc.Add(context.Background(), req)
	require.NoError(t, err)

	var add map[string]any
	require.NoError(t, json.Unmarshal([]byte(audit.events[0].Details), &add))
	for k, want := range map[string]any{
		"relation": "deploys_from", "subject_kind": "asset", "subject_id": "a-1",
		"value": map[string]any{"repo": "acme/infra"}, "audience": []any{"111", "222"},
		"content_hash": n.ContentHash, "verify_by": n.VerifyBy.UTC().Format(time.RFC3339),
	} {
		require.Equal(t, want, add[k], k)
	}

	require.NoError(t, svc.Delete(context.Background(), n.ID, "boss@b.example"))
	var del map[string]any
	require.NoError(t, json.Unmarshal([]byte(audit.events[1].Details), &del))
	require.Equal(t, AuditActionDelete, audit.events[1].Action)
	for k, want := range map[string]any{
		"relation": "deploys_from", "subject_kind": "asset", "subject_id": "a-1",
		"value": map[string]any{"repo": "acme/infra"}, "audience": []any{"111", "222"},
		"content_hash": n.ContentHash, "verify_by": n.VerifyBy.UTC().Format(time.RFC3339),
	} {
		require.Equal(t, want, del[k], "delete: "+k)
	}

	plain, err := svc.Add(context.Background(), newReq("x", day))
	require.NoError(t, err)
	var pd map[string]any
	require.NoError(t, json.Unmarshal([]byte(audit.events[2].Details), &pd))
	require.NotContains(t, pd, "audience")
	require.NoError(t, svc.Delete(context.Background(), plain.ID, "b"))
}

func TestClaimsPaging(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	for i := range 5 {
		_, err := svc.Add(context.Background(), claimReq(RelationGroundRule, SubjectEstate, "estate", fmt.Sprintf(`{"text":"rule %d"}`, i)))
		require.NoError(t, err)
	}
	_, err := svc.Add(context.Background(), claimReq(RelationRunbook, SubjectAsset, "a-1", `{"url":"https://a.example.com"}`))
	require.NoError(t, err)
	_, err = svc.Add(context.Background(), newReq("a plain note", day))
	require.NoError(t, err)

	var got []string
	cursor := ""
	for pages := 0; ; pages++ {
		require.Less(t, pages, 10)
		rows, next, err := svc.ListClaims(context.Background(), "", "", cursor, 4)
		require.NoError(t, err)
		require.LessOrEqual(t, len(rows), 4)
		for _, r := range rows {
			got = append(got, r.ID)
			require.True(t, r.IsClaim(), "plain notes are not in a claims listing")
		}
		if next == "" {
			break
		}
		cursor = next
	}
	require.Len(t, got, 6)
	require.Len(t, uniqueStrings(got), 6, "no claim repeats across pages")

	rows, next, err := svc.ListClaims(context.Background(), SubjectEstate, "", "", 10)
	require.NoError(t, err)
	require.Len(t, rows, 5)
	require.Empty(t, next)
	rows, _, err = svc.ListClaims(context.Background(), SubjectAsset, "a-1", "", 10)
	require.NoError(t, err)
	require.Len(t, rows, 1)

	_, _, err = svc.ListClaims(context.Background(), "", "", "not-a-cursor", 10)
	require.ErrorIs(t, err, ErrInvalidCursor)
	for _, limit := range []int{0, -1, MaxListRows + 1} {
		_, _, err = svc.ListClaims(context.Background(), "", "", "", limit)
		require.ErrorIs(t, err, ErrInvalidLimit)
	}
	_, _, err = svc.ListClaims(context.Background(), "user", "", "", 10)
	require.ErrorIs(t, err, ErrInvalidSubjectKind)
	require.ErrorContains(t, err, "subject_kind must be asset, finding, account, repo or estate",
		"a claim read names the kinds it accepts, not the plain-note pair")
}

func TestRelationPaging_ReportsAndResumesAfterCap(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	for i := range MaxListRows + 3 {
		id := fmt.Sprintf("00000000-0000-0000-0001-%012d", i)
		repo.rows[id] = Note{ID: id, Relation: RelationNote, Status: StatusConfirmed, SubjectKind: SubjectAsset, SubjectID: "a-1", CreatedAt: testNow, ExpiresAt: testNow.Add(day)}
	}
	h := NewHandler(svc)
	get := func(query string) relationListResponse {
		rec := httptest.NewRecorder()
		h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?relation=note"+query, nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var page relationListResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
		return page
	}
	first := get("")
	require.True(t, first.Truncated)
	require.Len(t, first.Notes, MaxListRows)
	require.NotEmpty(t, first.NextCursor)
	second := get("&cursor=" + first.NextCursor)
	require.False(t, second.Truncated)
	require.Empty(t, second.NextCursor)
	require.Len(t, second.Notes, 3)
	require.NotEqual(t, first.Notes[len(first.Notes)-1].ID, second.Notes[0].ID)
}

func TestClaimReads_NameTheSubjectKindsTheyAccept(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	_, err := svc.ListByRelation(context.Background(), RelationRunbook, "planet", "")
	require.ErrorIs(t, err, ErrInvalidSubjectKind)
	require.ErrorContains(t, err, "asset, finding, account, repo or estate")
	_, err = svc.SearchKnowledge(context.Background(), Search{SubjectKind: SubjectFinding})
	require.ErrorIs(t, err, ErrInvalidSubjectKind)
	require.ErrorContains(t, err, "subject_kind must be asset, account, repo or estate")
	_, err = svc.ForSubject(context.Background(), SubjectAccount, "a-1")
	require.ErrorContains(t, err, "subject_kind must be asset or finding", "a plain note still names its own pair")
}

func TestWriteInputError_NamesTheCallsSubjectKinds(t *testing.T) {
	w := httptest.NewRecorder()
	require.True(t, writeInputError(w, fmt.Errorf("ListClaims: %w", SubjectKindError{Valid: claimReadSubjectKinds})))
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "subject_kind must be asset, finding, account, repo or estate")
}

func uniqueStrings(in []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range in {
		out[s] = true
	}
	return out
}

func TestCursorRoundTrip(t *testing.T) {
	c := PageCursor{CreatedAt: testNow.Add(123456789), ID: "00000000-0000-0000-0000-000000000007"}
	got, err := DecodeCursor(c.Encode())
	require.NoError(t, err)
	require.True(t, c.CreatedAt.Equal(got.CreatedAt))
	require.Equal(t, c.ID, got.ID)
	id := "00000000-0000-0000-0000-000000000007"
	for _, bad := range []string{"", "!!", "bm9wZQ", PageCursor{CreatedAt: testNow, ID: "nope"}.Encode(),
		PageCursor{CreatedAt: time.Date(1999, 12, 31, 0, 0, 0, 0, time.UTC), ID: id}.Encode(),
		PageCursor{CreatedAt: time.Date(2101, 1, 1, 0, 0, 0, 0, time.UTC), ID: id}.Encode(),
		PageCursor{CreatedAt: time.Time{}, ID: id}.Encode()} {
		_, err := DecodeCursor(bad)
		require.ErrorIs(t, err, ErrInvalidCursor, bad)
	}
}

func TestListHandler_ClaimsAll(t *testing.T) {
	h, _, _ := newTestHandler()
	for i := range 5 {
		require.Equal(t, http.StatusCreated, doAdd(h, claimBody("ground_rule", "estate", "estate", fmt.Sprintf(`{"text":"r%d"}`, i), ``)).Code)
	}
	require.Equal(t, http.StatusCreated, doAdd(h, claimBody("runbook", "asset", "a-1", `{"url":"https://a.example.com"}`, ``)).Code)
	require.Equal(t, http.StatusCreated, doAdd(h, addBody("plain")).Code)

	get := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?"+query, nil))
		return rec
	}
	rec := get("claims=all&limit=4")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var first []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &first))
	require.Len(t, first, 4)
	cursor := rec.Header().Get(NextCursorHeader)
	require.NotEmpty(t, cursor)

	rec = get("claims=all&limit=4&cursor=" + cursor)
	var second []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &second))
	require.Len(t, second, 2)
	require.Empty(t, rec.Header().Get(NextCursorHeader), "the last page has no cursor")

	rec = get("claims=all&subject_kind=asset&subject_id=a-1")
	require.JSONEq(t, `1`, fmt.Sprint(len(decodeList(t, rec))))
	require.Equal(t, "runbook", decodeList(t, rec)[0]["relation"])
	require.Equal(t, "answer", decodeList(t, rec)[0]["use"])

	require.JSONEq(t, `[]`, get("claims=all&subject_kind=account").Body.String(), "an empty page is [], not null")

	for _, q := range []string{"limit=10&subject_kind=asset&subject_id=a", "cursor=abc&subject_kind=asset&subject_id=a", "relation=runbook&limit=0", "claims=some", "claims=all&relation=runbook", "claims=all&limit=0", "claims=all&limit=201", "claims=all&limit=x", "claims=all&cursor=zzz", "claims=all&cursor=" + PageCursor{CreatedAt: time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC), ID: "00000000-0000-0000-0000-000000000007"}.Encode(), "claims=all&subject_kind=user"} {
		require.Equal(t, http.StatusBadRequest, get(q).Code, q)
	}
}

func decodeList(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var out []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

func TestListHandler_PlainListRefusesClaimOnlySubjects(t *testing.T) {
	h, _, _ := newTestHandler()
	for _, url := range []string{"/api/notes?subject_kind=account&subject_id=1", "/api/notes?subject_kind=estate&subject_id=estate"} {
		rec := httptest.NewRecorder()
		h.List(rec, httptest.NewRequest(http.MethodGet, url, nil))
		require.Equal(t, http.StatusBadRequest, rec.Code, url)
		require.Contains(t, rec.Body.String(), "asset or finding")
	}
}

func TestAddHandler_TooManyClaims_409(t *testing.T) {
	h, _, _ := newTestHandler()
	for i := range MaxActiveClaimsPerSubject {
		require.Equal(t, http.StatusCreated, doAdd(h, claimBody("runbook", "asset", "a-1", fmt.Sprintf(`{"url":"https://a.example.com/%d"}`, i), ``)).Code)
	}
	require.Equal(t, http.StatusConflict, doAdd(h, claimBody("runbook", "asset", "a-1", `{"url":"https://a.example.com/x"}`, ``)).Code)
}

func TestKnowledgeFor_InvisibleClaimNeverCausesWithheld(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	seedClaim(t, repo, "c-out", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`, "222")
	for _, state := range []string{CheckMissing, CheckUnknown} {
		repo.checks["c-out"] = AnchorCheck{NoteID: "c-out", State: state, CheckedAt: testNow}
		got, err := svc.KnowledgeFor(scopedCtx(t, "111"), "a-1", "111", nil)
		require.NoError(t, err)
		require.Nil(t, got, "a claim the caller may not see, withheld or not, leaves no trace")
	}
}
