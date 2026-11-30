//go:build integration

package finding

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

func TestFindingObservationHistoryLongIDsAndLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	prefix := "finding-history-" + uuid.NewString() + "-"
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, ch.Exec(cleanup, "DELETE FROM findings WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
	})
	old := time.Now().UTC().Truncate(time.Second).Add(-40 * 24 * time.Hour)
	ids := make([]string, 601)
	want := make(map[string]time.Time, len(ids))
	for i := range ids {
		ids[i] = fmt.Sprintf("%s%04d-%s", prefix, i, strings.Repeat("é'\\", 512))
		switch i % 4 {
		case 0:
			want[ids[i]] = old.Add(20 * 24 * time.Hour)
		case 1, 2:
			want[ids[i]] = old
		case 3:
			want[ids[i]] = time.Time{}
		}
	}
	for version := range 2 {
		require.NoError(t, ch.Batch(ctx, `INSERT INTO findings (id,source,type,severity,title,resource_id,detected_at,first_detected_at,synced_at,resolved_at)`, func(b driver.Batch) error {
			for i, id := range ids {
				detected, first, resolved := old.Add(time.Duration(10+10*version)*24*time.Hour), time.Unix(0, 0).UTC(), time.Unix(0, 0).UTC()
				source := "history-a"
				if i%4 == 1 {
					first = old
				}
				if i%4 == 2 && version == 0 {
					first = old
				}
				if i%4 == 2 && version == 1 {
					source = "history-b"
					resolved = time.Now().UTC()
				}
				if i%4 == 3 {
					detected = time.Unix(0, 0).UTC()
				}
				if err := b.Append(id, source, "misconfiguration", "high", "version", id, detected, first, old.Add(time.Duration(version)*time.Second), resolved); err != nil {
					return err
				}
			}
			return nil
		}))
	}
	request := append(append([]string{}, ids...), ids[0], ids[1], "missing")
	repo := NewCHRepo(ch)
	got, err := repo.FirstObservationsByIDs(ctx, request)
	require.NoError(t, err)
	require.Len(t, got, len(want))
	for id, stamp := range want {
		require.True(t, stamp.Equal(got[id]), "history mismatch %s", id[:40])
	}

	// The newly written observation must itself retain age after old versions disappear.
	found := make([]Finding, 0, len(ids))
	now := time.Now().UTC().Truncate(time.Second)
	for i, id := range ids {
		if i%4 == 3 {
			want[id] = now
		}
		found = append(found, Finding{ID: id, Source: "history-b", Title: "reappeared", Severity: SeverityLow, DetectedAt: now})
	}
	require.NoError(t, NewService(repo).RecordObserved(ctx, found))
	count := 0
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, title, severity string
			var first, resolved time.Time
			if e := rows.Scan(&id, &title, &severity, &first, &resolved); e != nil {
				return e
			}
			require.Equal(t, "reappeared", title)
			require.Equal(t, "low", severity)
			require.True(t, want[id].Equal(first))
			require.Less(t, resolved.Year(), 2000)
			count++
		}
		return rows.Err()
	}, `SELECT id,argMax(title,synced_at),argMax(severity,synced_at),argMax(first_detected_at,synced_at),argMax(resolved_at,synced_at) FROM findings WHERE source='history-b' AND startsWith(id,?) GROUP BY id HAVING argMax(title,synced_at)='reappeared'`, prefix))
	require.Equal(t, len(found), count)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	got, e := repo.FirstObservationsByIDs(canceled, ids)
	require.ErrorIs(t, e, context.Canceled)
	require.Nil(t, got)
	got, e = repo.FirstObservationsByIDs(ctx, []string{strings.Repeat("x", (32<<10)+1)})
	require.Error(t, e)
	require.Nil(t, got)
	oversized := append(append([]string{}, ids...), strings.Repeat("x", (32<<10)+1))
	got, e = repo.FirstObservationsByIDs(ctx, oversized)
	require.Error(t, e)
	require.Nil(t, got)
}

func TestFindingObservationTransportLeastPrivilege(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse with test administrator")
	}
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	database := strings.TrimPrefix(u.Path, "/")
	require.Regexp(t, regexp.MustCompile(`^[a-zA-Z0-9_]+$`), database)
	ctx := t.Context()
	admin, err := db.NewCH(ctx, dsn, 1)
	require.NoError(t, err)
	defer admin.Close()
	user := "finding_history_select_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := uuid.NewString()
	require.NoError(t, admin.Exec(ctx, "CREATE USER "+user+" IDENTIFIED BY ?", password))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// Keep cleanup independent of the test context and open its own client.
		ch, err := db.NewCH(cleanup, dsn, 1)
		require.NoError(t, err)
		defer ch.Close()
		require.NoError(t, ch.Exec(cleanup, "DROP USER "+user))
	})
	require.NoError(t, admin.Exec(ctx, "GRANT SELECT ON "+database+".findings TO "+user))
	u.User = url.UserPassword(user, password)
	reader, err := db.NewCH(ctx, u.String(), 1)
	require.NoError(t, err)
	defer reader.Close()
	var grants []string
	require.NoError(t, reader.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var grant string
			if err := rows.Scan(&grant); err != nil {
				return err
			}
			grants = append(grants, grant)
		}
		return rows.Err()
	}, "SHOW GRANTS"))
	require.Len(t, grants, 1)
	require.Contains(t, grants[0], "GRANT SELECT ON "+database+".findings")
	ids := make([]string, 601)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-%d", user, i)
	}
	got, err := NewCHRepo(reader).FirstObservationsByIDs(ctx, ids)
	require.NoError(t, err, "native input with SELECT must need no SQL CREATE privilege")
	require.Empty(t, got)
	err = reader.Exec(ctx, "CREATE TEMPORARY TABLE forbidden_history_temp (id String)")
	var denied *clickhouse.Exception
	require.ErrorAs(t, err, &denied)
	require.EqualValues(t, 497, denied.Code, "explicit SQL DDL must remain forbidden")
}
