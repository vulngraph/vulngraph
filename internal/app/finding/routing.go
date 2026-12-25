package finding

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// ownerCond is the owner predicate over a stored owner_team expression, in
// asset.NormalizeOwner form: the team is stored OwnerContact'd at least, so
// only an email's domain is left to drop (asset.OwnerKeySQL, the email
// pattern bound). It must be one of f.OwnerIn, else equal to f.Owner.
func ownerCond(col string, f Filter) (string, []any) {
	key, keyArgs := asset.OwnerKeySQL(col)
	want := f.OwnerIn
	if len(want) == 0 {
		want = []string{asset.NormalizeOwner(f.Owner)}
	}
	in, args := dbutil.CHIn(want)
	return key + " IN (" + in + ")", append(keyArgs, args...)
}

// routingHaving builds the finding_enrichment-side HAVING for List's owner and
// environment filters (see selectFindingKeysArgMax). It reads the same argMax
// over enriched_at as hydration, so a page never returns a finding whose
// hydrated owner contradicts the filter that selected it. Returns "" when
// neither filter is set; otherwise " HAVING …" ready to append after GROUP BY.
func routingHaving(f Filter) (string, []any) {
	var (
		conds []string
		args  []any
	)
	switch {
	case f.Owner == OwnerUnowned:
		conds = append(conds, "argMax(owner_source, enriched_at) = 'none'")
	case f.Owner != "":
		c, a := ownerCond("argMax(owner_team, enriched_at)", f)
		conds = append(conds, c)
		args = append(args, a...)
	}
	if f.Environment != "" {
		conds = append(conds, "argMax(environment, enriched_at) = ?")
		args = append(args, f.Environment)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " HAVING " + strings.Join(conds, " AND "), args
}
