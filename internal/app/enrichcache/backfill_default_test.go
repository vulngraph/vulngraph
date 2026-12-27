package enrichcache

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

// A backfilled column's DEFAULT is its unknown value (ADR 116): a row
// written before the column existed, or not yet reached by its backfill,
// reads that DEFAULT, so it must read unknown, never clean. The column's
// definition is the last ClickHouse migration that adds or creates it.
func TestBackfillColumnsDefaultToUnknown(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "migrations", "clickhouse", "*.sql"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, l := range Fields {
		if l.Backfill == nil {
			continue
		}
		for col, unknown := range l.Backfill.Writes {
			def := regexp.MustCompile(`(?m)^\s*(?:ALTER TABLE finding_enrichment ADD COLUMN (?:IF NOT EXISTS )?)?` +
				regexp.QuoteMeta(col) + `\s+[A-Za-z0-9()]+\s+DEFAULT\s+'([^']*)'`)
			found := false
			for _, f := range files {
				body, err := os.ReadFile(f)
				require.NoError(t, err)
				if m := def.FindSubmatch(upSection(body)); m != nil {
					found = true
					require.Equal(t, unknown, string(m[1]), "%s: %s DEFAULT", filepath.Base(f), col)
				}
			}
			require.True(t, found, "no ClickHouse migration defines %s with a DEFAULT", col)
		}
	}
}

// upSection is a goose migration's Up half.
func upSection(body []byte) []byte {
	if i := regexp.MustCompile(`(?m)^-- \+goose Down`).FindIndex(body); i != nil {
		return body[:i[0]]
	}
	return body
}
