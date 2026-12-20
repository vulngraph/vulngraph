package clickhouse

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"
)

// PreciseVersionsWithFreshInstall is migration 3 as the binary registers it.
// It is the same version and source name as PreciseVersions, so goose's
// bookkeeping is unchanged, but a Shared database (ClickHouse Cloud) takes the
// fresh-install path. Every other engine runs rebuildVersions, which copies on
// Atomic and refuses elsewhere. 00003_precise_versions.go itself stays as it
// was released.
func PreciseVersionsWithFreshInstall() *goose.Migration {
	m := goose.NewGoMigration(3,
		&goose.GoFunc{RunDB: func(ctx context.Context, db *sql.DB) error { return versionsFor(ctx, db, "DateTime64(9)") }},
		&goose.GoFunc{RunDB: func(ctx context.Context, db *sql.DB) error { return versionsFor(ctx, db, "DateTime") }})
	m.Source = "00003_precise_versions.go"
	return m
}

func versionsFor(ctx context.Context, db *sql.DB, target string) error {
	var engine string
	if err := db.QueryRowContext(ctx, `SELECT engine FROM system.databases WHERE name=currentDatabase()`).Scan(&engine); err != nil {
		return fmt.Errorf("precise versions: database engine: %w", err)
	}
	if useFreshInstall(engine) {
		return freshInstall(ctx, sqlFreshStore{db}, engine, target)
	}
	return rebuildVersions(ctx, db, target)
}
