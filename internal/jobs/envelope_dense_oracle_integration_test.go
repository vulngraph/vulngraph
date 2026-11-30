//go:build integration

package jobs

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/db"
)

const envelopeDenseFindingQ = `SELECT id,argMax(resource_id,synced_at),argMax(severity,synced_at),argMax(resolved_at,synced_at)
 FROM findings WHERE source='envelope_dense' AND id>=? AND id<? GROUP BY id ORDER BY id`
const envelopeDenseCountsQ = `SELECT count(),countIf(resolved_at > toDateTime('2000-01-01')) FROM findings FINAL WHERE source='envelope_dense'`
const envelopeDenseFactorQ = `SELECT id,argMax(factors,synced_at) FROM signals WHERE id>=? AND id<? GROUP BY id ORDER BY id`

// Independent arithmetic oracle: do not use the collector's bucket array or
// generated findings. A page spans at most 1,000 assets / 20,000 findings.
func envelopeDenseExpectedCount(global int) int {
	switch x := global % 20; {
	case x == 0:
		return 300
	case x == 1:
		return 60
	case x < 5:
		return 10
	case x < 10:
		return 2
	default:
		return 0
	}
}

type envelopeDenseCursor struct {
	scope, local, ordinal, end, offset int
}

func (it *envelopeDenseCursor) next() (string, int) {
	for it.local < it.end {
		if it.ordinal < envelopeDenseExpectedCount(it.offset+it.local) {
			id := fmt.Sprintf("dense-%04d-%08d-%03d", it.scope, it.local, it.ordinal)
			it.ordinal++
			return id, it.local
		}
		it.local++
		it.ordinal = 0
	}
	return "", 0
}

func envelopeDensePages(sizes []int, visit func(c, start, end, offset int) error) error {
	offset := 0
	for c, n := range sizes {
		for start := 0; start < n; start += 1000 {
			if err := visit(c, start, min(start+1000, n), offset); err != nil {
				return err
			}
		}
		offset += n
	}
	return nil
}

func envelopeVerifyDenseFindings(ctx context.Context, ch *db.CH, sizes []int, scopes []envelopeScope, wave int) error {
	var count, resolved uint64
	qctx, done := context.WithTimeout(ctx, 60*time.Second)
	defer done()
	if err := ch.Select(qctx, func(rows driver.Rows) error {
		if !rows.Next() {
			return fmt.Errorf("dense logical count missing")
		}
		if err := rows.Scan(&count, &resolved); err != nil {
			return err
		}
		if rows.Next() {
			return fmt.Errorf("multiple dense count rows")
		}
		return rows.Err()
	}, envelopeDenseCountsQ); err != nil {
		return err
	}
	var want, retired uint64
	offset := 0
	for _, n := range sizes {
		for i := range n {
			amount := uint64(envelopeDenseExpectedCount(offset + i))
			want += amount
			if wave == 4 && i == 1 {
				retired += amount
			}
		}
		offset += n
	}
	if count != want || resolved != retired {
		return fmt.Errorf("dense logical/retired counts got %d/%d expected %d/%d", count, resolved, want, retired)
	}
	return envelopeDensePages(sizes, func(c, start, end, offset int) error {
		qctx, done := context.WithTimeout(ctx, 30*time.Second)
		defer done()
		it := envelopeDenseCursor{scope: c, local: start, end: end, offset: offset}
		err := ch.Select(qctx, func(rows driver.Rows) error {
			for rows.Next() {
				var id, resource, severity string
				var resolved time.Time
				if err := rows.Scan(&id, &resource, &severity, &resolved); err != nil {
					return err
				}
				wanted, local := it.next()
				if wanted == "" || id != wanted {
					return fmt.Errorf("dense finding identity: got %q, expected %q", id, wanted)
				}
				wantSeverity := "high"
				if wave >= 2 && local%100 == 1 {
					wantSeverity = "critical"
				}
				if resource != envelopeDenseResource(c, local, scopes[c]) || severity != wantSeverity || (resolved.Year() > 2000) != (wave == 4 && local == 1) {
					return fmt.Errorf("dense finding fields mismatch for %s", id)
				}
			}
			if err := rows.Err(); err != nil {
				return err
			}
			if id, _ := it.next(); id != "" {
				return fmt.Errorf("missing dense finding %s", id)
			}
			return nil
		}, envelopeDenseFindingQ, envelopeDenseID(c, start, 0), envelopeDenseID(c, end, 0))
		return err
	})
}

func envelopeAuditDenseFreshness(ctx context.Context, ch *db.CH, sizes []int, wave int, phase string) (audit envelopeFreshnessAudit, resultErr error) {
	audit = envelopeFreshnessAudit{Phase: phase, Wave: wave, At: time.Now().UTC()}
	// Set the full expected cardinality even if a query fails partway through.
	offset := 0
	for _, n := range sizes {
		for i := range n {
			if wave != 4 || i != 1 {
				audit.Expected += envelopeDenseExpectedCount(offset + i)
			}
		}
		offset += n
	}
	mark := func(id string) {
		if len(audit.Sample) < 20 {
			audit.Sample = append(audit.Sample, id)
		}
	}
	err := envelopeDensePages(sizes, func(c, start, end, offset int) error {
		qctx, done := context.WithTimeout(ctx, 30*time.Second)
		defer done()
		qctx = ch.WithQuerySettings(qctx, map[string]any{"log_comment": "envelope-all-finding-oracle"})
		it := envelopeDenseCursor{scope: c, local: start, end: end, offset: offset}
		want, local := it.next()
		missing := func() {
			if wave != 4 || local != 1 {
				audit.Missing++
				mark(want)
			}
			want, local = it.next()
		}
		audit.Queries++
		return ch.Select(qctx, func(rows driver.Rows) error {
			for rows.Next() {
				var id, factors string
				if err := rows.Scan(&id, &factors); err != nil {
					return err
				}
				for want != "" && want < id {
					missing()
				}
				if want == "" || id != want {
					return fmt.Errorf("unexpected or duplicate dense signal %q", id)
				}
				if wave != 4 || local != 1 {
					points := 30
					if wave >= 2 && local%100 == 1 {
						points = 40
					}
					if envelopeBaseFactorMatches(factors, points) {
						audit.Matched++
					} else {
						audit.Stale++
						mark(id)
					}
				}
				want, local = it.next()
			}
			if err := rows.Err(); err != nil {
				return err
			}
			for want != "" {
				missing()
			}
			return nil
		}, envelopeDenseFactorQ, envelopeDenseID(c, start, 0), envelopeDenseID(c, end, 0))
	})
	if err != nil {
		audit.Error = err.Error()
		return audit, err
	}
	audit.Complete = true
	return audit, nil
}

func envelopeVerifyDenseNative(t *testing.T, ctx context.Context, graph *graphstore.Service, sizes []int, scopes []envelopeScope, plan *envelopeDensePlan, wave int) {
	t.Helper()
	// Verify every non-anchor workload label and canonical ID. Repo has no score
	// column. Propagated anchor scores are not asserted; existence/topology have
	// separate exact checks. The asset-store oracle checks base risk for all IDs.
	for c, n := range sizes {
		label, prefix, first := "Asset", fmt.Sprintf("envelope-%04d-", c), 1
		switch scopes[c].Kind {
		case "kubernetes":
			label, prefix = "K8sWorkload", fmt.Sprintf("synthetic-cluster-%04d/pod/workloads/envelope-%04d-", c, c)
		case "github":
			label, first = "Repo", 0
		}
		scoreExpr := "a.score"
		if label == "Repo" {
			scoreExpr = "0"
		}
		want := n - first
		if wave == 4 {
			want--
		}
		next := first
		count, cursor := 0, ""
		for {
			// RunCypher clamps its row budget to 2,000 even if a caller asks for
			// more. Request one full page per scan and check the final count.
			const pageRows = 2000
			query := fmt.Sprintf("MATCH (a:%s) WHERE a.id STARTS WITH '%s' AND a.id > '%s' RETURN a.id AS id,%s AS score ORDER BY a.id LIMIT %d", label, prefix, cursor, scoreExpr, pageRows)
			result, err := graph.RunCypher(ctx, query, pageRows, pageRows)
			require.NoError(t, err)
			for _, row := range result.Rows {
				// The fixture IDs are zero-padded, so their exact canonical
				// sequence is also the query's lexical order. Comparing every
				// row to its expected ID catches omissions, extras and repeats.
				if wave == 4 && next == 1 {
					next++
				}
				if next >= n {
					t.Fatalf("scope %d: unexpected extra native row %v", c, row)
				}
				id := envelopeDenseResource(c, next, scopes[c])
				if row["id"] != id {
					t.Fatalf("scope %d: expected native ID %q, got %v", c, id, row["id"])
				}
				if label != "Repo" {
					wantScore := int32(plan.risk(c, next, wave))
					if row["score"] != wantScore {
						t.Fatalf("%s: expected score %d, got %v (%T)", id, wantScore, row["score"], row["score"])
					}
				}
				count++
				next++
				cursor = id
			}
			if len(result.Rows) < pageRows {
				break
			}
		}
		require.Equal(t, want, count, "all expected workload nodes must be returned in scope%d", c)
	}
}
