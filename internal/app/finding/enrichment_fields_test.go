package finding

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
)

// Every finding_enrichment column the enrichment writes belongs to exactly
// one enrichcache field, whose logic version says what it was computed
// under (ADR 116), or is one of the few no field computes. A column with no
// field could change on a logic fix that no version records, so the fix
// would reach no stored row; one claimed by two fields could be re-scored
// by the wrong one.
func TestEveryEnrichmentColumnHasOneField(t *testing.T) {
	m := regexp.MustCompile(`(?s)INSERT INTO finding_enrichment\s*\((.*?)\)`).FindStringSubmatch(insertEnrichment)
	require.Len(t, m, 2)
	var written []string
	for _, c := range strings.Split(m[1], ",") {
		written = append(written, strings.TrimSpace(c))
	}
	owner := map[string]enrichcache.Field{}
	for _, l := range enrichcache.Fields {
		for _, c := range l.Columns {
			owner[c] = l.Field
			require.Contains(t, written, c, "field %s declares %s, which the enrichment never writes", l.Field, c)
		}
	}
	for _, c := range written {
		_, versioned := owner[c]
		unversioned := slices.Contains(enrichcache.UnversionedColumns, c)
		require.True(t, versioned != unversioned, "column %s must belong to exactly one field, or be declared unversioned", c)
	}
}

// A backfilled column's unknown value is what a reader reads as unknown: a
// row not yet backfilled holds it, so it must never read as a measurement.
func TestBackfilledDependentsReadUnknownIsUnknown(t *testing.T) {
	l, ok := enrichcache.Logic(enrichcache.FieldDependents)
	require.True(t, ok)
	require.NotNil(t, l.Backfill)
	unknown, ok := l.Backfill.Writes["dependents_read"]
	require.True(t, ok)
	f := Finding{Dependents: 0, DependentsRead: unknown}
	require.False(t, f.DependentsKnown())
	require.Nil(t, f.KnownDependents(), "a row not yet backfilled never serves 0 dependents as a count")
	require.Equal(t, unknown, DependentsReadOf(false, false))
}
