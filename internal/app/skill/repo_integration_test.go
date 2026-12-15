//go:build integration

package skill

import (
	"context"
	"errors"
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

	first, err := repo.Install(ctx, rec("1.0.0", true), "")
	require.NoError(t, err)
	v1 := first.Record
	require.True(t, first.Changed)
	require.Nil(t, first.Previous)
	require.Equal(t, 1, v1.Revision)
	require.False(t, v1.InstalledAt.IsZero(), "DB default now() populates the timestamp")

	_, err = repo.Install(ctx, rec("1.1.0", false), "")
	require.ErrorIs(t, err, ErrStale, "a new skill that exists is a conflict")
	_, err = repo.Install(ctx, rec("1.1.0", false), strings.Repeat("0", 64))
	require.ErrorIs(t, err, ErrStale, "an update of some other revision")
	second, err := repo.Install(ctx, rec("1.1.0", false), v1.Digest)
	require.NoError(t, err)
	v2 := second.Record
	require.Equal(t, 2, v2.Revision)
	require.Equal(t, v1.Digest, second.Previous.Digest)
	require.True(t, v2.Enabled, "an update takes the flags of the row it re-read, not the ones it was sent with")
	require.True(t, v2.Required)
	same, err := repo.Install(ctx, rec("1.1.0", false), v2.Digest)
	require.NoError(t, err)
	require.False(t, same.Changed)
	require.Equal(t, 2, same.Record.Revision)

	cur, err := repo.Get(ctx, name)
	require.NoError(t, err)
	require.Equal(t, v2.Digest, cur.Digest)
	vs, err := repo.Versions(ctx, name)
	require.NoError(t, err)
	require.Len(t, vs, 2)
	require.Equal(t, 2, vs[0].Revision, "newest first")
	require.True(t, vs[0].Enabled)
	require.False(t, vs[1].Enabled, "installing a revision clears the flags of the older one")
	require.False(t, vs[1].Required)

	off, on := false, true
	_, err = repo.SetFlags(ctx, name, &on, nil, v1.Digest)
	require.ErrorIs(t, err, ErrStale, "the digest of an older revision")
	cleared, err := repo.SetFlags(ctx, name, &off, &off, "")
	require.NoError(t, err)
	require.False(t, cleared.Enabled)
	flagged, err := repo.SetFlags(ctx, name, &on, nil, v2.Digest)
	require.NoError(t, err)
	require.True(t, flagged.Enabled)
	require.False(t, flagged.Required, "a nil flag is left as it was")
	require.Equal(t, 2, flagged.Revision, "flags change on the latest revision only")
	_, err = repo.SetFlags(ctx, prefix+"-absent", &on, nil, v2.Digest)
	require.ErrorIs(t, err, ErrNotFound)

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

	_, err = repo.Install(ctx, rec("2.0.0", true), v2.Digest)
	require.ErrorIs(t, err, ErrStale, "an update of a skill deleted since it was reviewed")
	again, err := repo.Install(ctx, rec("2.0.0", true), "")
	require.NoError(t, err)
	v3 := again.Record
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

	// Eight admins install different content over the same reviewed revision:
	// exactly one wins and the rest see ErrStale.
	repo := NewPGRepo(pool)
	name := prefix + "-race"
	base := skillText(name, "1.0.0", "base")
	_, err = repo.Install(ctx, Record{Name: name, Version: "1.0.0", Digest: Digest(base), Content: base, InstalledBy: "u"}, "")
	require.NoError(t, err)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			content := skillText(name, fmt.Sprintf("1.%d", i+1), strings.Repeat("x", i+1))
			_, err := repo.Install(ctx, Record{Name: name, Version: fmt.Sprintf("1.%d", i+1), Digest: Digest(content), Content: content, InstalledBy: "u"}, Digest(base))
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	var won, stale int
	for err := range results {
		switch {
		case err == nil:
			won++
		case errors.Is(err, ErrStale):
			stale++
		default:
			require.NoError(t, err)
		}
	}
	require.Equal(t, 1, won)
	require.Equal(t, 7, stale)

	// Eight first installs of one new name: one wins.
	fresh := prefix + "-fresh"
	results = make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			content := skillText(fresh, "1.0.0", strings.Repeat("y", i+1))
			_, err := repo.Install(ctx, Record{Name: fresh, Version: "1.0.0", Digest: Digest(content), Content: content, InstalledBy: "u"}, "")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	won, stale = 0, 0
	for err := range results {
		if err == nil {
			won++
		} else if errors.Is(err, ErrStale) {
			stale++
		}
	}
	require.Equal(t, 1, won)
	require.Equal(t, 7, stale)
}
