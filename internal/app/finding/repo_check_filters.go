package finding

import (
	"fmt"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// checkCategories is the one definition of each Findings "type": a predicate
// on a check id (%[1]s). The web UI sends the name and labels it; it holds no
// copy of the rule. check_id is part of a finding's deterministic id, so these
// can run before the argMax collapse.
var checkCategories = map[string]string{
	"privesc":       "(positionCaseInsensitive(%[1]s, 'privesc') > 0 OR (positionCaseInsensitive(%[1]s, 'cluster-admin') > 0 AND positionCaseInsensitive(%[1]s, 'k8s-') = 0))",
	"k8s":           "startsWith(lower(%[1]s), 'k8s-')",
	"exposure":      "multiSearchAnyCaseInsensitive(%[1]s, ['public', 'internet', 'exposed', 'world-open', 'facing', 'eip'])",
	"dns":           "multiSearchAnyCaseInsensitive(%[1]s, ['dns', 'cname', 'takeover'])",
	"cert":          "positionCaseInsensitive(%[1]s, 'cert') > 0",
	"vulnerability": "(startsWith(lower(%[1]s), 'cve-') OR startsWith(lower(%[1]s), 'ghsa-') OR positionCaseInsensitive(%[1]s, 'osv') > 0)",
	"network":       "multiSearchAnyCaseInsensitive(%[1]s, ['security-group', 'firewall', 'node-port', 'sg-'])",
	"audit":         "multiSearchAnyCaseInsensitive(%[1]s, ['cloudtrail', 'logging', 'audit'])",
}

// checkProviders derives a finding's provider from its check id (%[1]s) and
// source (%[2]s): findings carry no provider column. Both are identity
// columns, so the predicate can run before the argMax collapse.
var checkProviders = map[string]string{
	"aws":        "(startsWith(%[1]s, 'aws-') OR startsWith(%[1]s, 'CVE'))",
	"gcp":        "(startsWith(%[1]s, 'gcp-') OR startsWith(%[1]s, 'gcp_'))",
	"github":     "(startsWith(%[1]s, 'github-') OR position(%[2]s, 'supply') > 0)",
	"kubernetes": "startsWith(%[1]s, 'k8s-')",
}

// identityConds are the filters on a finding's identity columns (check_id,
// source): one value per id across every version, so they are safe before
// the argMax collapse and prune the rows it aggregates. checkCol and
// sourceCol name the columns as the query's scope sees them.
func identityConds(f Filter, checkCol, sourceCol string) ([]string, []any) {
	var (
		conds []string
		args  []any
	)
	if c, ok := checkCategories[f.Category]; ok {
		conds = append(conds, fmt.Sprintf(c, checkCol))
	}
	if p, ok := checkProviders[f.Provider]; ok {
		conds = append(conds, fmt.Sprintf(p, checkCol, sourceCol))
	}
	if len(f.CheckIDIn) > 0 {
		ph, in := dbutil.CHIn(f.CheckIDIn)
		conds = append(conds, checkCol+" IN ("+ph+")")
		args = append(args, in...)
	}
	return conds, args
}

// searchCond matches f.Search as a case-insensitive substring of a finding's
// title, check id or resource id. title is rewritten by re-observation, so a
// caller applies it to the latest version (after the argMax collapse); on the
// raw rows it only discovers candidates.
func searchCond(f Filter, titleCol, checkCol, resourceCol string) (string, []any) {
	if f.Search == "" {
		return "", nil
	}
	cond := "(positionCaseInsensitive(" + titleCol + ", ?) > 0 OR positionCaseInsensitive(" + checkCol +
		", ?) > 0 OR positionCaseInsensitive(" + resourceCol + ", ?) > 0)"
	return cond, []any{f.Search, f.Search, f.Search}
}
