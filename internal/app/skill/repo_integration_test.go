//go:build integration

package skill

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

const pgDSN = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"

// Requires `docker compose up` and applied migrations (graph migrate), including 00035_skills.
func TestPGRepo_SkillLifecycle(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	prefix := "it-" + time.Now().Format("150405")
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM skills WHERE name LIKE $1", prefix+"%")
		require.NoError(t, err)
	})
	repo := NewPGRepo(pool)
	name := prefix + "-lifecycle"
	rec := func(version string, enabled bool) Record {
		content := skillText(name, version, "body "+version)
		return Record{Name: name, Version: version, Digest: Digest(content), Content: content, InstalledBy: "admin@b.example", Enabled: enabled, Required: enabled}
	}

	_, err = repo.Get(ctx, name)
	require.ErrorIs(t, err, ErrNotFound)

	v1, err := repo.Insert(ctx, rec("1.0.0", true))
	require.NoError(t, err)
	require.Equal(t, 1, v1.Revision)
	require.False(t, v1.InstalledAt.IsZero(), "DB default now() populates the timestamp")

	v2, err := repo.Insert(ctx, rec("1.1.0", false))
	require.NoError(t, err)
	require.Equal(t, 2, v2.Revision)

	cur, err := repo.Get(ctx, name)
	require.NoError(t, err)
	require.Equal(t, v2.Digest, cur.Digest)
	vs, err := repo.Versions(ctx, name)
	require.NoError(t, err)
	require.Len(t, vs, 2)
	require.Equal(t, 2, vs[0].Revision, "newest first")
	require.False(t, vs[1].Enabled, "installing a revision clears the flags of the older one")
	require.False(t, vs[1].Required)

	on := true
	flagged, err := repo.SetFlags(ctx, name, &on, nil)
	require.NoError(t, err)
	require.True(t, flagged.Enabled)
	require.False(t, flagged.Required, "a nil flag is left as it was")
	require.Equal(t, 2, flagged.Revision, "flags change on the latest revision only")

	latest, err := repo.Latest(ctx)
	require.NoError(t, err)
	var seen int
	for _, r := range latest {
		if r.Name == name {
			seen++
			require.Equal(t, 2, r.Revision)
		}
	}
	require.Equal(t, 1, seen, "one row per skill")

	require.NoError(t, repo.Delete(ctx, name))
	_, err = repo.Get(ctx, name)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, repo.Delete(ctx, name), ErrNotFound)
	var kept int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM skills WHERE name = $1", name).Scan(&kept))
	require.Equal(t, 2, kept, "delete keeps every revision for audit")

	v3, err := repo.Insert(ctx, rec("2.0.0", true))
	require.NoError(t, err)
	require.Equal(t, 3, v3.Revision, "a reinstall continues the revision numbers")
	vs, err = repo.Versions(ctx, name)
	require.NoError(t, err)
	require.Len(t, vs, 1, "the deleted revisions are not listed")
}

func TestPGRepo_SkillConstraintsAndConcurrentInstall(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	prefix := "it-" + time.Now().Format("150405")
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM skills WHERE name LIKE $1", prefix+"%")
		require.NoError(t, err)
	})

	for name, q := range map[string]string{
		"bad name":      "INSERT INTO skills (name, revision, version, digest, content, installed_by) VALUES ('Bad Name', 1, '1', repeat('a', 64), 'x', 'u')",
		"bad digest":    "INSERT INTO skills (name, revision, version, digest, content, installed_by) VALUES ('" + prefix + "-d', 1, '1', 'short', 'x', 'u')",
		"zero revision": "INSERT INTO skills (name, revision, version, digest, content, installed_by) VALUES ('" + prefix + "-r', 0, '1', repeat('a', 64), 'x', 'u')",
	} {
		_, err := pool.Exec(ctx, q)
		require.Error(t, err, name)
	}

	// Concurrent installs of one name each get their own revision.
	repo := NewPGRepo(pool)
	name := prefix + "-race"
	var wg sync.WaitGroup
	revs := make(chan int, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			content := skillText(name, fmt.Sprintf("1.%d", i), strings.Repeat("x", i+1))
			r, err := repo.Insert(ctx, Record{Name: name, Version: fmt.Sprintf("1.%d", i), Digest: Digest(content), Content: content, InstalledBy: "u"})
			if err == nil {
				revs <- r.Revision
			}
		}()
	}
	wg.Wait()
	close(revs)
	seen := map[int]bool{}
	for r := range revs {
		require.False(t, seen[r], "revision %d was handed out twice", r)
		seen[r] = true
	}
	require.Len(t, seen, 8)
}
