package finding

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// Cluster collapses every finding of one check from one source into a single
// row — the unit a human actually triages. An IaC declaration (SourceIaC) of a
// check is its own cluster: counted with the live findings of that check, it
// would make the instance count disagree with every count of live resources. The same check (e.g. an IAM privilege-escalation rule)
// fires on hundreds of resources; listing each instance buries ~20 real issues
// under thousands of rows. A cluster carries the worst score/band across its
// instances, how many there are, and how many distinct resources they hit.
type Cluster struct {
	CheckID     string
	Title       string
	Severity    Severity
	Source      string
	Remediation string // how to fix it, from the top instance (TopFindingID)
	// Remediations is how many distinct remediation texts the instances carry.
	// Above 1 the representative text is one instance's fix, not the cluster's.
	Remediations   int
	TopFindingID   string // the highest-scored instance (smallest id on a tie), for a link to it
	MaxScore       uint8  // highest enriched score across the cluster's instances
	UnscoredCount  int    // instances without current enrichment
	WorstBand      string // score band of the top instance
	Instances      int    // total findings in the cluster
	Resources      int    // distinct resources affected
	KnownExploited bool   // any instance is CISA-KEV
	LastDetected   time.Time
	// GrantedBy is the policy statements behind a privilege-escalation
	// cluster (GrantedByKey): a check's instances are clustered per grant, so
	// one managed policy shared by thousands of roles is one row to fix.
	// Empty for every other check.
	GrantedBy string
	// EscalationProven and EscalationUnknown count the instances whose
	// escalation verdict (EscalationKey) was proven and unknown; an instance
	// with neither is not a privilege-escalation finding, or predates the
	// verdict.
	EscalationProven  int
	EscalationUnknown int
}

// topInstanceKey orders a cluster's instances for argMin: highest score first,
// then smallest id. Instances often tie on score, and argMax(_, score) returns
// whichever tied row the aggregation met first, so every representative column
// takes this one key: the top finding and its title, severity, fix and band are
// one instance, the same on every read.
const topInstanceKey = `(-toInt16(score), id)`

const topFindingIDExpr = `argMin(id, ` + topInstanceKey + `)`

// clustersByCheck groups deduplicated open findings by check into clusters.
// The inner GROUP BY (source, id) collapses ReplacingMergeTree versions via
// argMax, not FINAL — a source-filtered FINAL full-scans the table (skip
// indexes don't apply under FINAL; CLAUDE.md). check_id and resource_id are
// baked into the deterministic finding ID so grouping on them is version-safe.
// HAVING drops resolved findings: a fully-remediated check must not
// linger as a cluster carrying its old max_score/KEV flags. The first %s is
// the pre-aggregation WHERE on identity columns (source, check id), the second
// the latest-version conditions appended to that HAVING (the search), the
// third the score band filter on the joined enrichment (clusterBandCond).
//
// score/score_band/known_exploited come from finding_enrichment via a LEFT
// JOIN — `findings` carries no enrichment columns. The inner subquery (aliased
// legacy) exposes id so the join can key on it; the outer aggregation takes
// the representative title/severity/remediation/band from the top instance
// (topInstanceKey).
const clustersByCheck = `SELECT
		check_id,
		argMin(ftitle, ` + topInstanceKey + `)   AS title,
		min(ftitle)                AS title_min,
		max(ftitle)                AS title_max,
		min(reverse(ftitle))       AS title_rev_min,
		max(reverse(ftitle))       AS title_rev_max,
		argMin(severity, ` + topInstanceKey + `) AS severity,
		source,
		argMin(fix, ` + topInstanceKey + `)      AS remediation,
		uniqExact(fix)             AS remediations,
		` + topFindingIDExpr + `   AS top_finding_id,
		max(score)                 AS max_score,
		argMin(score_band, ` + topInstanceKey + `) AS worst_band,
		count()                    AS instances,
		countIf(score_band = '' OR enriched_at < toDateTime64(now() - INTERVAL 48 HOUR, 3)) AS unscored,
		uniqExact(resource_id)     AS resources,
		max(known_exploited)       AS kev,
		max(detected_at)           AS last_detected,
		granted_by,
		countIf(escalation = '` + EscalationProven + `')  AS proven,
		countIf(escalation = '` + EscalationUnknown + `') AS unproven,
		count() OVER ()            AS total_checks
	FROM (
		SELECT legacy.id           AS id,
			legacy.check_id        AS check_id,
			legacy.source          AS source,
			legacy.resource_id     AS resource_id,
			legacy.title           AS ftitle,
			legacy.severity        AS severity,
			legacy.remediation     AS fix,
			fe.score                AS score,
			fe.enriched_at          AS enriched_at,
			fe.score_band           AS score_band,
			fe.known_exploited      AS known_exploited,
			legacy.detected_at      AS detected_at,
			legacy.granted_by       AS granted_by,
			legacy.escalation       AS escalation
		FROM (
			SELECT id, check_id, source, resource_id,
				argMax(tags['` + GrantedByKey + `'], synced_at)  AS granted_by,
				argMax(tags['` + EscalationKey + `'], synced_at) AS escalation,
				argMax(title, synced_at)       AS title,
				argMax(severity, synced_at)    AS severity,
				argMax(remediation, synced_at) AS remediation,
				argMax(detected_at, synced_at) AS detected_at,
				argMax(resolved_at, synced_at) AS resolved_at
			FROM findings
			%s
			GROUP BY source, id, check_id, resource_id
			HAVING resolved_at < toDateTime('2000-01-01 00:00:00') AND ` + NotAlertOnlyCond + `%s
		) legacy
		LEFT JOIN (
			SELECT id,
				argMax(score, enriched_at)          AS score,
				argMax(score_band, enriched_at)     AS score_band,
				argMax(known_exploited, enriched_at) AS known_exploited,
				max(enriched_at) AS enriched_at
			FROM finding_enrichment
			GROUP BY id
		) fe ON legacy.id = fe.id%s
	)
	GROUP BY source, check_id, granted_by
	ORDER BY max_score DESC, instances DESC, source, check_id, granted_by
	LIMIT ? OFFSET ?`

// ClusterPage is which clusters a read returns: those of the findings of one
// score band (Band, empty for every band), from after the first Offset
// clusters (Filter.Limit sizes it). The list pages by offset because its
// order is over aggregates. Band is here, not on Filter, because only the
// cluster read takes it: the summary's by_band counts that band, and the
// band's clusters add up to it.
type ClusterPage struct {
	Offset int
	Band   string
}

// clusterLimit caps the cluster list. The original "tens of distinct checks"
// assumption is false at scale — every CVE is its own check_id, so the estate
// carries hundreds of clusters and this limit genuinely truncates. total_checks
// (count() OVER (), computed after GROUP BY but before LIMIT) reports the true
// population so the UI can disclose the truncation instead of presenting the
// page size as a total.
const clusterLimit = 500

// Clusters returns findings grouped by check, worst-score first, plus the true
// number of clusters before the LIMIT so callers can disclose truncation.
// f.Limit, when set, returns fewer than clusterLimit.
// page selects the clusters; source and check id break score ties, so the
// pages of an unchanged estate neither repeat nor skip a cluster.
// Source, CheckIDIn, Category, Provider and Search narrow the instances; when
// they do, the total is that of the narrowed set. Other Filter fields are
// ignored (a per-check rollup filtered by score/severity would hide instances
// that belong to the cluster).
func (r *CHRepo) Clusters(ctx context.Context, f Filter, page ClusterPage) ([]Cluster, int, error) {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	query, args := clustersQuery(f, page)

	var out []Cluster
	var totalChecks uint64
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				c         Cluster
				severity  string
				maxScore  uint8
				kev       uint8
				instances uint64 // count() / uniq() are UInt64; downcast explicitly (CLAUDE.md)
				unscored  uint64
				resources uint64
				fixes     uint64
				proven    uint64
				unproven  uint64
				titles    sharedTitles
			)
			if err := rows.Scan(
				&c.CheckID, &c.Title, &titles.lo, &titles.hi, &titles.revLo, &titles.revHi, &severity, &c.Source, &c.Remediation, &fixes, &c.TopFindingID,
				&maxScore, &c.WorstBand, &instances, &unscored, &resources, &kev, &c.LastDetected,
				&c.GrantedBy, &proven, &unproven, &totalChecks,
			); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			c.Severity = Severity(severity)
			c.MaxScore = maxScore
			c.Instances = int(instances)
			c.UnscoredCount = int(unscored)
			c.Resources = int(resources)
			c.Title = clusterTitle(c.Title, c.CheckID, c.Resources, titles)
			c.Remediations = int(fixes)
			c.KnownExploited = kev != 0
			c.EscalationProven, c.EscalationUnknown = int(proven), int(unproven)
			out = append(out, c)
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("Clusters: %w", err)
	}
	return out, int(totalChecks), nil
}

// clustersQuery is Clusters' statement. With no filter it is the full-table
// read; a filter narrows the aggregated rows first: identity columns directly,
// and the search through the ids whose rows ever matched, rechecked on each
// id's latest version.
func clustersQuery(f Filter, page ClusterPage) (string, []any) {
	var conds []string
	var args []any
	if f.Source != "" {
		conds = append(conds, "source = ?")
		args = append(args, f.Source)
	}
	idConds, idArgs := identityConds(f, "check_id", "source", "resource_id")
	conds = append(conds, idConds...)
	args = append(args, idArgs...)
	search, searchArgs := searchCond(f, "title", "check_id", "resource_id")
	having := ""
	if search != "" {
		conds = append(conds, "id IN (SELECT id FROM findings WHERE "+NotAlertOnlyCond+" AND "+search+")")
		args = append(args, searchArgs...)
		having = " AND " + search
		args = append(args, searchArgs...)
	}
	limit := clusterLimit
	if f.Limit > 0 && f.Limit < clusterLimit {
		limit = f.Limit
	}
	offset := max(page.Offset, 0)
	band := ""
	if page.Band != "" {
		band = clusterBandCond
	}
	if len(conds) == 0 {
		// The full-table read: the band, when set, is its one argument
		// before the page.
		if band != "" {
			return fmt.Sprintf(clustersLatestRows, band), []any{page.Band, limit, offset}
		}
		return fmt.Sprintf(clustersLatestRows, ""), []any{limit, offset}
	}
	query := fmt.Sprintf(clustersByCheck, "WHERE "+strings.Join(conds, " AND "), having, band)
	if band != "" {
		args = append(args, page.Band)
	}
	return query, append(args, limit, offset)
}

// clusterBandCond keeps the instances of one score band (ClusterPage.Band):
// the latest enrichment's score_band, the column the summary's by_band
// counts, so the band's clusters add up to its by_band count. An unenriched
// instance has no band and is in none.
const clusterBandCond = "\n\t\tWHERE fe.score_band = ?"

// clusterTitle is the title every instance of a cluster shares. A per-resource
// title ("CVE-X in snapd 2.78 on 1 instance (ami A)") taken from the top
// instance alone named one AMI and "1 instance" on a row of three resources.
// The shared prefix and suffix, each cut to whole words, are joined by "…"
// ("EKS cluster … has GuardDuty findings but is not in inventory"). The prefix
// is cut before an unclosed "(" and stripped of a trailing count ("1
// instance" describes one member, never the row) and a dangling connector;
// the suffix is cut after an unopened ")" and stripped of a leading count or
// connector. When they share under two words, the row is the check id with
// its resource count: the top title is one member's, and named that member's
// AMI and "1 instance" on a row of three resources. One title throughout is
// kept as it is.
func clusterTitle(top, checkID string, resources int, t sharedTitles) string {
	if t.lo == t.hi {
		return top
	}
	prefix := sharedPrefix(t.lo, t.hi)
	suffix := sharedSuffix(t.revLo, t.revHi)
	p, s := strings.Join(prefix, " "), strings.Join(suffix, " ")
	if len(p)+len(s) >= min(len(t.lo), len(t.hi)) {
		// They overlap: one title runs on from the other.
		suffix, s = nil, ""
	}
	if len(prefix)+len(suffix) < 2 {
		head := checkID
		if head == "" {
			head = top
		}
		return fmt.Sprintf("%s (%d resources)", head, resources)
	}
	switch {
	case s == "":
		return p
	case p == "":
		return "… " + s
	}
	return p + " … " + s
}

// sharedTitles are a cluster's lexicographic min and max titles, and the min
// and max of its titles reversed. The common prefix of lo and hi is the
// prefix every title shares, and the common prefix of revLo and revHi,
// reversed, the suffix every title shares: exact over every instance.
type sharedTitles struct{ lo, hi, revLo, revHi string }

// sharedPrefix is the whole words lo and hi begin with, trimmed as
// clusterTitle says.
func sharedPrefix(lo, hi string) []string {
	n := commonPrefixLen(lo, hi)
	wordEnd := func(s string) bool { return n == len(s) || s[n] == ' ' }
	p := lo[:n]
	if !wordEnd(lo) || !wordEnd(hi) {
		p = p[:max(strings.LastIndexByte(p, ' '), 0)]
	}
	if i := strings.LastIndexByte(p, '('); i >= 0 && !strings.Contains(p[i:], ")") {
		p = p[:i]
	}
	words := strings.Fields(p)
	for {
		k := len(words)
		switch {
		case k == 0:
			return nil
		case danglingTitleWord(words[k-1]) || isCount(words[k-1]):
			words = words[:k-1]
		case k >= 2 && isCount(words[k-2]):
			words = words[:k-2]
		default:
			return words
		}
	}
}

// sharedSuffix is the whole words every title ends with, read from the
// reversed min and max titles (ClickHouse reverse() reverses bytes).
func sharedSuffix(revLo, revHi string) []string {
	n := commonPrefixLen(revLo, revHi)
	wordStart := func(rev string) bool { return n == len(rev) || rev[n] == ' ' }
	s := reverseBytes(revLo[:n])
	if !wordStart(revLo) || !wordStart(revHi) {
		_, s, _ = strings.Cut(s, " ")
	}
	if i := strings.IndexByte(s, ')'); i >= 0 && !strings.Contains(s[:i], "(") {
		s = s[i+1:]
	}
	words := strings.Fields(s)
	for len(words) > 0 && (isCount(words[0]) || danglingTitleWord(strings.TrimLeft(words[0], ",:;)-"))) {
		words = words[1:]
	}
	return words
}

func commonPrefixLen(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

func reverseBytes(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func isCount(w string) bool {
	_, err := strconv.Atoi(w)
	return err == nil
}

// danglingTitleWord is a word a shared title prefix must not end on.
func danglingTitleWord(w string) bool {
	switch strings.ToLower(strings.TrimRight(w, ",:;(-")) {
	case "", "on", "in", "of", "for", "at", "to", "with", "from", "by", "and", "or", "the", "a", "an":
		return true
	}
	return false
}

// Clusters returns findings grouped by check, worst-score first — the triage
// view — plus the true cluster count before the LIMIT.
func (s *Service) Clusters(ctx context.Context, f Filter, page ClusterPage) ([]Cluster, int, error) {
	return s.repo.Clusters(ctx, f, page)
}
