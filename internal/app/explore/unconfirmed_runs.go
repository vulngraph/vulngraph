package explore

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// UnconfirmedRunsCountQuery counts the loaded runs_image edges a workload's
// latest sweep did not re-read (graphschema.PropConfirmed "false").
var UnconfirmedRunsCountQuery = "MATCH ()-[r:" + strings.Join(graphschema.ConfirmedRels(), "|") +
	"]->() WHERE r." + graphschema.PropConfirmed + " = 'false' RETURN count(r) AS n"

// NamesConfirmedRel reports a query that names a rel carrying
// graphschema.PropConfirmed (RunsImage, RunsImageAsset).
func NamesConfirmedRel(query string) bool {
	tokens := queryTokens(query)
	for _, rel := range graphschema.ConfirmedRels() {
		if tokens[rel] {
			return true
		}
	}
	return false
}

// UnconfirmedRunsNote is the warning a Cypher answer naming those rels
// carries while unconfirmed edges are loaded, or "" when none is. A failed
// count says so, never "none".
func UnconfirmedRunsNote(ctx context.Context, runner CypherRunner) string {
	res, err := runner.RunCypher(ctx, UnconfirmedRunsCountQuery, adminUnconfirmedCaps, adminUnconfirmedCaps)
	if err != nil || res.Truncated || len(res.Rows) != 1 {
		log.FromContext(ctx).Warn().Err(err).Msg("explore: unconfirmed runs_image count unread")
		return "whether any runs_image edge is unconfirmed could not be read: an edge a workload's latest sweep did not re-read " +
			"carries confirmed = 'false' and does not show that the workload runs the image"
	}
	n, ok := rowCount(res.Rows[0]["n"])
	if !ok {
		return "whether any runs_image edge is unconfirmed could not be read"
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d runs_image edges are unconfirmed (confirmed = 'false'): the workload's latest sweep did not re-read "+
		"them, so whether it runs the image is unknown; filter on r.confirmed to tell them apart", n)
}
