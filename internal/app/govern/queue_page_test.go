package govern

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// threeClusters is a pending store of three single-finding clusters.
func threeClusters() (fakePending, fakeFindings) {
	pending := fakePending{entries: []reasoncache.Entry{
		{FindingID: "f1", ActionClass: "isolate", Outcome: "escalated"},
		{FindingID: "f2", ActionClass: "remediate", Outcome: "escalated"},
		{FindingID: "f3", ActionClass: "observe", Outcome: "escalated"},
	}}
	finds := fakeFindings{byID: map[string]finding.Finding{
		"f1": {ID: "f1", CheckID: "guardduty-exfil", Score: 81, ScoreBand: "page"},
		"f2": {ID: "f2", CheckID: "aws-s3-public", Score: 60},
		"f3": {ID: "f3", CheckID: "aws-ec2-public-ip", Score: 30},
	}}
	return pending, finds
}

// A scan that reads fewer decisions than are pending says so: the queue is
// never presented as complete when it is not.
func TestQueue_ReportsTheScanCut(t *testing.T) {
	pending, finds := threeClusters()
	pending.total = map[string]int{"isolate": 1, "remediate": 1, "observe": 1200}
	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{})

	q, err := s.Queue(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, 1202, q.DecisionsTotal)
	require.Equal(t, 3, q.DecisionsRead)
	require.True(t, q.Truncated())
	resp, err := NewQueueResponse(q, "", 0)
	require.NoError(t, err)
	require.True(t, resp.Truncated)
	require.True(t, resp.TotalLowerBound, "a cut scan's cluster count is a floor")
	require.Equal(t, 1202, resp.DecisionsTotal)

	// The class filter narrows the count as it narrows the scan.
	q, err = s.Queue(context.Background(), "isolate")
	require.NoError(t, err)
	require.Equal(t, 1, q.DecisionsTotal)
	require.False(t, q.Truncated())

	pending.total = nil
	q, err = svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).Queue(context.Background(), "")
	require.NoError(t, err)
	require.False(t, q.Truncated(), "a scan that read every pending decision is complete")
	resp, err = NewQueueResponse(q, "", 0)
	require.NoError(t, err)
	require.False(t, resp.TotalLowerBound, "a complete scan's cluster count is exact")
}

// Pages cover the queue once, in order, and the last page has no cursor.
func TestNewQueueResponse_Pages(t *testing.T) {
	q := Queue{Items: []QueueItem{{ClusterKey: "a"}, {ClusterKey: "b"}, {ClusterKey: "c"}}, DecisionsTotal: 3, DecisionsRead: 3}
	first, err := NewQueueResponse(q, "", 2)
	require.NoError(t, err)
	require.Equal(t, 3, first.Total)
	require.Len(t, first.Items, 2)
	require.NotEmpty(t, first.NextCursor)
	last, err := NewQueueResponse(q, first.NextCursor, 2)
	require.NoError(t, err)
	require.Len(t, last.Items, 1)
	require.Equal(t, "c", last.Items[0].ClusterKey)
	require.Empty(t, last.NextCursor)

	all, err := NewQueueResponse(q, "", 0)
	require.NoError(t, err)
	require.Len(t, all.Items, 3, "no limit is every cluster")

	for _, bad := range []string{"x", "0", "4", "-1"} {
		page, err := NewQueueResponse(q, bad, 2)
		require.NoErrorf(t, err, "cursor %q", bad)
		require.Truef(t, page.CursorStale, "a cursor the queue cannot place is stale, %q", bad)
		require.Equal(t, "a", page.Items[0].ClusterKey, "and the page starts over")
	}
}

func TestQueueHandler_PagesAndRefusesABadLimit(t *testing.T) {
	pending, finds := threeClusters()
	h := NewHandler(svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}))

	for _, bad := range []string{"limit=0", "limit=x", "limit=201"} {
		rec := httptest.NewRecorder()
		h.Queue(rec, httptest.NewRequest(http.MethodGet, "/api/queue?"+bad, nil))
		require.Equalf(t, http.StatusBadRequest, rec.Code, bad)
	}

	rec := httptest.NewRecorder()
	h.Queue(rec, httptest.NewRequest(http.MethodGet, "/api/queue?limit=1", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var resp QueueResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Items, 1)
	require.Equal(t, 3, resp.Total)
	require.NotEmpty(t, resp.NextCursor)
}

// queueOf is a queue of clusters ranked by worst score, sorted as Queue
// sorts them.
func queueOf(scores map[string]uint8) Queue {
	var items []QueueItem
	for k, s := range scores {
		items = append(items, QueueItem{ClusterKey: k, WorstScore: s})
	}
	sort.Slice(items, func(i, j int) bool { return rankOf(items[i], false).before(rankOf(items[j], false)) })
	return Queue{Items: items}
}

func keysOf(items []QueueItemResponse) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.ClusterKey
	}
	return out
}

// The cursor holds the sort values of the page's last cluster, so the next
// page starts at the first cluster that sorts after them. When that cluster
// moves down between pages (a finding resolved and its worst score fell),
// the clusters it passed are still read; it may be read again, but none is
// skipped. A cluster landing ahead of the boundary does not shift the page.
func TestNewQueueResponse_ABoundaryClusterThatMovesDownSkipsNothing(t *testing.T) {
	before := queueOf(map[string]uint8{"a": 90, "b": 80, "c": 70, "d": 60, "e": 50})
	first, err := NewQueueResponse(before, "", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, keysOf(first.Items))

	// b, the boundary, falls below c and d.
	after := queueOf(map[string]uint8{"a": 90, "b": 55, "c": 70, "d": 60, "e": 50})
	var seen []string
	cursor := first.NextCursor
	for cursor != "" {
		page, err := NewQueueResponse(after, cursor, 2)
		require.NoError(t, err)
		require.False(t, page.CursorStale)
		seen = append(seen, keysOf(page.Items)...)
		cursor = page.NextCursor
	}
	for _, k := range []string{"c", "d", "e"} {
		require.Contains(t, seen, k, "no cluster after the boundary is skipped")
	}

	grown := queueOf(map[string]uint8{"new": 95, "a": 90, "b": 80, "c": 70, "d": 60, "e": 50})
	page, err := NewQueueResponse(grown, first.NextCursor, 2)
	require.NoError(t, err)
	require.Equal(t, []string{"c", "d"}, keysOf(page.Items), "a cluster ahead of the boundary does not shift the page")

	gone := queueOf(map[string]uint8{"c": 70})
	page, err = NewQueueResponse(gone, first.NextCursor, 2)
	require.NoError(t, err, "a shrunken queue does not refuse a cursor it issued")
	require.Equal(t, []string{"c"}, keysOf(page.Items))
}

// openDecisions is n pending observe decisions on open findings, f0 first.
func openDecisions(n int) (fakePending, fakeFindings) {
	entries := make([]reasoncache.Entry, n)
	finds := fakeFindings{byID: map[string]finding.Finding{}}
	for i := range entries {
		id := fmt.Sprintf("f%d", i)
		entries[i] = reasoncache.Entry{FindingID: id, ActionClass: "observe", Outcome: "escalated"}
		finds.byID[id] = finding.Finding{ID: id, CheckID: "aws-ec2-public-ip", Score: 30}
	}
	return fakePending{entries: entries}, finds
}

// One row past the cap marks the queue truncated even when the count, read
// apart from the scan, says nothing more is pending.
func TestQueue_AnOverfullScanIsTruncatedWhateverTheCount(t *testing.T) {
	pending, finds := openDecisions(pendingScanLimit + 1)
	pending.total = map[string]int{"observe": pendingScanLimit}
	q, err := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).Queue(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, pendingScanLimit, q.DecisionsRead)
	require.True(t, q.Truncated())
	require.Greater(t, q.DecisionsTotal, q.DecisionsRead)
	require.NotEmpty(t, q.NextScanCursor, "a cut scan says where to resume")
}

// Decisions a verdict covers or whose finding closed are dropped before the
// cap, not after it: a window spent on them reads on until the page holds
// pendingScanLimit open decisions, so an older open one is not lost behind
// them, and a queue whose only open decisions lie past a window of closed
// ones is not empty.
func TestQueue_DropsClosedDecisionsBeforeTheCap(t *testing.T) {
	pending, finds := openDecisions(pendingScanLimit + 2)
	for i := range pendingScanLimit {
		f := finds.byID[fmt.Sprintf("f%d", i)]
		f.ResolvedAt = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		finds.byID[f.ID] = f
	}
	var reads []int
	pending.reads = &reads
	q, err := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).Queue(context.Background(), "")
	require.NoError(t, err)
	require.Len(t, q.Items, 1)
	require.Equal(t, []string{fmt.Sprintf("f%d", pendingScanLimit), fmt.Sprintf("f%d", pendingScanLimit+1)}, q.Items[0].FindingIDs)
	require.Equal(t, pendingScanLimit+2, q.DecisionsRead)
	require.False(t, q.Truncated(), "every pending decision was read")
	require.Empty(t, q.NextScanCursor)
	require.Len(t, reads, 2, "the second window was read because the first kept nothing")
}

// The scan stops after maxScanWindows windows that keep nothing, and still
// says it was cut and where to resume, so Home never reads it as empty.
func TestQueue_ABoundedScanOfClosedDecisionsIsCut(t *testing.T) {
	n := maxScanWindows*pendingScanLimit + 1
	pending, finds := openDecisions(n)
	for id, f := range finds.byID {
		if id != fmt.Sprintf("f%d", n-1) {
			f.ResolvedAt = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			finds.byID[id] = f
		}
	}
	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{})
	q, err := s.Queue(context.Background(), "")
	require.NoError(t, err)
	require.Empty(t, q.Items)
	require.True(t, q.Truncated())
	require.Equal(t, maxScanWindows*pendingScanLimit, q.DecisionsRead)
	sum := SummarizeQueue(q.Items)
	require.Zero(t, sum.Verdicts)

	// The cursor reads the decision past the bound.
	next, err := s.QueueFrom(context.Background(), "", q.NextScanCursor)
	require.NoError(t, err)
	require.Len(t, next.Items, 1)
	require.Equal(t, []string{fmt.Sprintf("f%d", n-1)}, next.Items[0].FindingIDs)
	require.Empty(t, next.NextScanCursor)
}

// Paging by scan cursor reads every pending decision exactly once, and a
// cursor issued for another action class, or garbled, is refused.
func TestQueueFrom_PagesPastTheCap(t *testing.T) {
	pending, finds := openDecisions(2*pendingScanLimit + 5)
	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{})
	seen := map[string]int{}
	cursor := ""
	for range 4 {
		q, err := s.QueueFrom(context.Background(), "", cursor)
		require.NoError(t, err)
		for _, it := range q.Items {
			for _, id := range it.FindingIDs {
				seen[id]++
			}
		}
		if q.NextScanCursor == "" {
			break
		}
		cursor = q.NextScanCursor
	}
	require.Len(t, seen, 2*pendingScanLimit+5)
	for id, n := range seen {
		require.Equal(t, 1, n, id)
	}

	q, err := s.Queue(context.Background(), "")
	require.NoError(t, err)
	_, err = s.QueueFrom(context.Background(), "isolate", q.NextScanCursor)
	require.ErrorIs(t, err, ErrInvalidQueuePage)
	_, err = s.QueueFrom(context.Background(), "", "!!")
	require.ErrorIs(t, err, ErrInvalidQueuePage)

	h := NewHandler(s)
	rec := httptest.NewRecorder()
	h.Queue(rec, httptest.NewRequest(http.MethodGet, "/api/queue?scan_cursor=garbled", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	rec = httptest.NewRecorder()
	h.Queue(rec, httptest.NewRequest(http.MethodGet, "/api/queue", nil))
	var resp QueueResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, q.NextScanCursor, resp.NextScanCursor)
}

// A decision whose queue priority was never recorded gets it from its
// finding, so the next scan ranks it in place; a known one is left alone.
func TestQueue_StampsUnknownQueuePriorities(t *testing.T) {
	pending, finds := openDecisions(2)
	pending.entries[1].QueuePriority, pending.entries[1].QueuePriorityKnown = 7, true
	f := finds.byID["f0"]
	f.MustFixClass, f.ScoreBand, f.Score = "must_fix", "high", 61
	finds.byID["f0"] = f
	pending.stamped = map[string]int{}
	_, err := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).Queue(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, map[string]int{"f0": respond.QueuePriority(f)}, pending.stamped)
}

// A verdict finds its targets whatever the queue's scan window holds: a
// cluster read through an action_class filter can lie beyond the
// unfiltered scan, and resolving it must not fail as "not pending".
func TestResolve_FindsTargetsBeyondTheScanWindow(t *testing.T) {
	pending := pendingOf("observe", "f1")
	pending.scan = -1 // the unfiltered scan reads none of them
	s := svc(&fakeVerdicts{}, pending, s3Findings("f1"), &fakeOutcomes{}, &fakeAudit{})
	require.NoError(t, s.Resolve(context.Background(), ResolveInput{FindingIDs: []string{"f1"}, Verdict: VerdictDenied, Actor: "admin@x.example"}))
}

// The pending scan ranks containment ahead of observe BEFORE its limit, so a
// full window cuts observe decisions first. Ranked after the limit, an
// estate's observe noise filled the window and the only isolate cluster
// vanished from the queue. Within a class it ranks by urgency, then oldest
// first: newest first, the cap dropped an old must-fix decision that no tool
// could then read.
func TestListPendingRanksByClassBeforeTheLimit(t *testing.T) {
	src, err := os.ReadFile("../../db/queries/reasoncache.sql")
	require.NoError(t, err)
	_, q, ok := strings.Cut(string(src), "-- name: ListPendingReasoning :many")
	require.True(t, ok)
	q, _, _ = strings.Cut(q, "-- name:")
	order := "ORDER BY scan_class_rank, COALESCE(queue_priority, 1000000) DESC, decided_at, finding_id"
	orderAt, limitAt := strings.Index(q, order), strings.Index(q, "LIMIT sqlc.arg('row_limit')")
	require.Positive(t, orderAt, "the scan orders by action class, then urgency, then age")
	require.Less(t, orderAt, limitAt, "before the limit")
	require.Contains(t, q, "(scan_class_rank, -COALESCE(queue_priority, 1000000), decided_at, finding_id) >",
		"the cursor resumes in the order the scan reads")
	require.Equal(t, 1_000_000, reasoncache.UnknownQueuePriority, "the sentinel the query and the scan key share")

	mig, err := os.ReadFile("../../../migrations/postgres/00076_reasoning_cache_queue_priority.sql")
	require.NoError(t, err)
	q = string(mig)
	rank := func(class string) int { return strings.Index(q, "WHEN '"+class+"' THEN") }
	for _, class := range []string{"isolate", "destroy", "remediate", "modify", "observe"} {
		require.Positivef(t, rank(class), "%s is ranked", class)
	}
	require.Less(t, rank("isolate"), rank("remediate"))
	require.Less(t, rank("remediate"), rank("observe"))
	require.Contains(t, q, "WHEN 'observe' THEN 5 ELSE 4 END", "observe ranks below every other class")
}
