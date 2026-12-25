package asset

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// The search index expressions. Each must be the expression its index in
// migrations/clickhouse/00014_asset_search_indexes.sql was built on, text for
// text: ClickHouse uses a skip index only for a predicate on the identical
// expression (TestSearchIndexExpressionsMatchMigration pins them).
const (
	ipTokensExpr = `arrayConcat(if(isIPv4String(private_ip), [private_ip, concat(arrayStringConcat(arraySlice(splitByChar('.', private_ip), 1, 3), '.'), '.'), concat(arrayStringConcat(arraySlice(splitByChar('.', private_ip), 1, 2), '.'), '.'), concat(arrayStringConcat(arraySlice(splitByChar('.', private_ip), 1, 1), '.'), '.')], [lower(private_ip)]), if(isIPv4String(public_ip), [public_ip, concat(arrayStringConcat(arraySlice(splitByChar('.', public_ip), 1, 3), '.'), '.'), concat(arrayStringConcat(arraySlice(splitByChar('.', public_ip), 1, 2), '.'), '.'), concat(arrayStringConcat(arraySlice(splitByChar('.', public_ip), 1, 1), '.'), '.')], [lower(public_ip)]))`
	tagPairsExpr = `arrayMap((k, v) -> concat(k, '=', v), mapKeys(tags), mapValues(tags))`
	tagKeysExpr  = `mapKeys(tags)`
)

// indexedAssetIDs is the candidate set of an indexed predicate: the ids whose
// stored versions match it, read without FINAL so the skip index prunes the
// granules. Any version matching is enough to be a candidate; the list
// re-checks the predicate on the current version, and gates it with
// inventoryReadCond, so a candidate whose latest row no longer matches, or
// that is not live inventory, is dropped there. %s is the predicate.
const indexedAssetIDs = `SELECT id FROM assets WHERE %s`

// pred is one SQL predicate and its args. index, when set, is an indexed
// form selecting a superset of the matching ids (indexedAssetIDs).
//
// key is the same predicate on the stored rows' sort-key column (raw.type),
// set for a predicate on the type alone: the argMax key select applies it to
// the stored rows before it groups them, so the read is pruned by the primary
// key as FINAL's is (FINAL dedupes on (type, id), so a row of another type was
// never part of the group either). cond is still checked on the collapsed row.
type pred struct {
	cond      string
	args      []any
	index     string
	indexArgs []any
	key       string
}

// listPreds builds the inventory filter's predicates. inventoryReadCond comes
// first, so the WHERE clause is never empty and every later clause is an AND.
func listPreds(f Filter) []pred {
	preds := []pred{{cond: inventoryReadCond}}
	add := func(cond string, args ...any) { preds = append(preds, pred{cond: cond, args: args}) }
	if cond, arg := providerCond(f.Provider); cond != "" {
		add(cond, arg...)
	}
	if f.Kind != "" {
		preds = append(preds, pred{cond: kindCond(f.Kind), key: kindCondOn("raw.type", f.Kind)})
	}
	if f.Type != "" {
		preds = append(preds, pred{cond: "type = ?", args: []any{f.Type}, key: "raw.type = ?"})
	}
	if f.Region != "" {
		add("region = ?", f.Region)
	}
	if len(f.Regions) > 0 {
		ph, args := dbutil.CHIn(f.Regions)
		add("region IN ("+ph+")", args...)
	}
	if f.AccountID != "" {
		add("account_id = ?", f.AccountID)
	}
	if len(f.Accounts) > 0 {
		ph, args := dbutil.CHIn(f.Accounts)
		add("account_id IN ("+ph+")", args...)
	}
	if len(f.AccountIn) > 0 {
		ph, args := dbutil.CHIn(f.AccountIn)
		add("account_id IN ("+ph+")", args...)
	}
	if len(f.IDNotIn) > 0 {
		ph, args := dbutil.CHIn(f.IDNotIn)
		add("id NOT IN ("+ph+")", args...)
	}
	if f.Search != "" {
		cond, args := assetSearchCondition(f.Search)
		add(cond, args...)
	}
	if p, ok := searchPred(f.Term); ok {
		preds = append(preds, p)
	}
	for _, t := range f.Tags {
		preds = append(preds, tagPred(t))
	}
	if f.Owner.Team != "" && len(f.Owner.Keys) > 0 {
		cond, args := ownerCandidateCond(f.Owner.Keys, f.Owner.matchKeys())
		add(cond, args...)
	}
	switch {
	case f.Exposure == PublicAccessConfirmed:
		add(exposureConfirmedIDs)
	case f.Exposure == PublicAccessPossible:
		add(exposureClaimingIDs + " AND NOT " + exposureConfirmedIDs)
	case f.Exposed:
		add(exposureClaimingIDs)
	}
	if f.SeenWithin > 0 {
		add("last_seen >= now() - INTERVAL ? SECOND", int64(f.SeenWithin/time.Second))
	}
	if f.Running.State != RunningAny {
		add(runningCond(f.Running))
	}
	if f.MinScore > 0 {
		add("risk_score >= ?", f.MinScore)
	}
	return preds
}

// kindCond selects a kind's types; resources are every type no other kind
// lists. The type lists are hard-coded literals (KindTypes), never input.
func kindCond(k Kind) string { return kindCondOn("type", k) }

// kindCondOn is kindCond on a named type column: the key select's inner WHERE
// reads raw.type, the stored column, because its own type is the argMax alias
// (ClickHouse error 184 for an aggregate in WHERE).
func kindCondOn(col string, k Kind) string {
	if k == KindResource {
		var other []string
		for _, kk := range []Kind{KindCode, KindSoftware, KindIdentity} {
			other = append(other, KindTypes[kk]...)
		}
		return col + " NOT IN (" + quotedCSV(other) + ")"
	}
	return col + " IN (" + quotedCSV(KindTypes[k]) + ")"
}

// searchPred matches a parsed search. An address, an IPv4 range, an ARN, an
// AWS id and an image digest are matched through an index (the address
// tokens, or the id bloom filter); the rest are matched on the scanned row.
func searchPred(t SearchTerm) (pred, bool) {
	switch t.Kind {
	case SearchNone:
		return pred{}, false
	case SearchIP:
		return pred{
			cond:  "(lower(private_ip) = ? OR lower(public_ip) = ?)",
			args:  []any{t.Value, t.Value},
			index: "has(" + ipTokensExpr + ", ?)", indexArgs: []any{t.Value},
		}, true
	case SearchCIDR:
		return cidrPred(t.Prefix), true
	case SearchARN:
		return arnPred(t.Value), true
	case SearchCloudID:
		// An AWS id keys some assets bare (an EC2 instance is "i-…") and
		// others inside their ARN (an EFS file system is "…:file-system/fs-…"),
		// so the id is matched whole or as the ARN's resource suffix. A
		// suffix has no index; the predicate is a scan of the id column.
		return pred{
			cond: "(id = ? OR endsWith(id, ?) OR endsWith(id, ?))",
			args: []any{t.Value, "/" + t.Value, ":" + t.Value},
		}, true
	case SearchImageDigest:
		ids := []any{"image/" + t.Value, t.Value}
		return pred{cond: "id IN (?, ?)", args: ids, index: "id IN (?, ?)", indexArgs: ids}, true
	case SearchImageRef:
		return pred{cond: "type = 'container_image' AND positionCaseInsensitive(name, ?) > 0", args: []any{t.Raw}}, true
	case SearchPackage:
		// The purl's version runs from its "@" to a qualifier ("?"), a subpath
		// ("#") or the end, so 4.17.21 never matches 4.17.210.
		return pred{
			cond: "type = 'package' AND lower(name) = lower(?) AND match(id, ?)",
			args: []any{t.Name, purlVersionPattern(t.Version)},
		}, true
	case SearchRepo:
		return pred{cond: "(lower(name) = lower(?) OR id = ?)", args: []any{t.Raw, t.Raw}}, true
	default: // text, hostname
		cond, args := assetSearchCondition(t.Value)
		return pred{cond: cond, args: args}, true
	}
}

// arnPred matches an ARN: the asset keyed by it, or the asset keyed by its
// resource id alone (an EC2 instance is keyed "i-…") in the ARN's own account,
// so arn:aws:iam::111:role/deploy never finds another account's "deploy". An
// S3 ARN names no account; its bucket name is matched among buckets only.
// Any other ARN without an account matches whole only.
func arnPred(arn string) pred {
	res, hasRes := ARNResourceID(arn)
	service, account := arnServiceAccount(arn)
	switch {
	case hasRes && account != "":
		return pred{cond: "(id = ? OR (id = ? AND account_id = ?))", args: []any{arn, res, account},
			index: "id IN (?, ?)", indexArgs: []any{arn, res}}
	case hasRes && service == "s3":
		return pred{cond: "(id = ? OR (id = ? AND type = 's3_bucket'))", args: []any{arn, res},
			index: "id IN (?, ?)", indexArgs: []any{arn, res}}
	}
	return pred{cond: "id = ?", args: []any{arn}, index: "id = ?", indexArgs: []any{arn}}
}

// purlVersionPattern is the re2 pattern for a version in a purl id, in its
// written and its purl-encoded form (a Go "+incompatible" is "%2B").
func purlVersionPattern(version string) string {
	alts := []string{regexp.QuoteMeta(version)}
	if enc := strings.ReplaceAll(version, "+", "%2B"); enc != version {
		alts = append(alts, regexp.QuoteMeta(enc))
	}
	return "(?i)@(" + strings.Join(alts, "|") + ")([?#]|$)"
}

// cidrPred matches an address in a range. An IPv4 range of /8 or narrower is
// one token of the address index (its /24, /16 or /8 prefix) and then the
// exact check; an IPv6 range has no prefix tokens and is the exact check
// alone. isIPAddressInRange throws on a string that is not an address, so an
// empty or other-family column is checked as an address of the other family,
// which no range contains.
func cidrPred(p netip.Prefix) pred {
	family, other := "isIPv4String", "'::'"
	if p.Addr().Is6() {
		family, other = "isIPv6String", "'0.0.0.0'"
	}
	in := func(col string) string {
		return "isIPAddressInRange(if(" + family + "(" + col + "), " + col + ", " + other + "), ?)"
	}
	out := pred{cond: "(" + in("private_ip") + " OR " + in("public_ip") + ")", args: []any{p.String(), p.String()}}
	if p.Addr().Is4() {
		out.index, out.indexArgs = "has("+ipTokensExpr+", ?)", []any{ipv4PrefixToken(p)}
	}
	return out
}

// ipv4PrefixToken is the coarsest address-index token covering p: the /24,
// /16 or /8 prefix of its address, as ipTokensExpr writes it ("10.1.").
func ipv4PrefixToken(p netip.Prefix) string {
	o := p.Addr().As4()
	switch {
	case p.Bits() >= 24:
		return fmt.Sprintf("%d.%d.%d.", o[0], o[1], o[2])
	case p.Bits() >= 16:
		return fmt.Sprintf("%d.%d.", o[0], o[1])
	default:
		return fmt.Sprintf("%d.", o[0])
	}
}

// tagPred matches a tag, through the tag-pair or tag-key index.
func tagPred(t TagFilter) pred {
	if !t.HasValue {
		return pred{cond: "mapContains(tags, ?)", args: []any{t.Key}, index: "has(" + tagKeysExpr + ", ?)", indexArgs: []any{t.Key}}
	}
	return pred{
		cond: "mapContains(tags, ?) AND tags[?] = ?", args: []any{t.Key, t.Key, t.Value},
		index: "has(" + tagPairsExpr + ", ?)", indexArgs: []any{t.Key + "=" + t.Value},
	}
}

// ownerDeclaredIDs are the assets some repository declares (fresh defined_in
// edges): the only untagged assets other than repositories that a tier below
// the owner tag can give an owner.
var ownerDeclaredIDs = `id IN (SELECT src_id FROM graph_edges WHERE edge_type = '` + EdgeTypeDefinedIn +
	`' AND ` + graphschema.EdgeFreshnessCond + ` AND ` + graphschema.LegacyMentionCond + `)`

// ownerCandidateCond selects the candidates of an owner filter: an owner tag
// whose NormalizeOwner key is one of matchKeys (a tag owner IS the resolved
// owner), or no owner tag on a repository (its own CODEOWNERS) or on a
// declared asset (its declaring repository). Lister resolves the candidates
// and keeps those whose resolved owner matches. The tag owner is computed once
// and named (ownerNormAlias); the keys are bound, never interpolated.
func ownerCandidateCond(keys, matchKeys []string) (string, []any) {
	expr, args := ownerTagExpr(keys)
	in, inArgs := dbutil.CHIn(matchKeys)
	cond := "(((" + expr + ") AS " + ownerNormAlias + ") IN (" + in + ") OR (" + ownerNormAlias +
		" = '' AND (type = 'github_repo' OR " + ownerDeclaredIDs + ")))"
	return cond, append(append([]any{}, args...), inArgs...)
}

// ownerTagExpr is the normalised tag owner of a row ("" when no owner key
// has a value), and its args: NormalizeOwner in ClickHouse.
func ownerTagExpr(keys []string) (string, []any) {
	var parts []string
	var args []any
	for _, k := range keys {
		parts = append(parts, "trimBoth(tags[?]) != ''", "trimBoth(tags[?])")
		args = append(args, k, k)
	}
	// NormalizeOwner in two steps, as in Go: OwnerContact (lower-case, a
	// handle's "@" and team path dropped), then the email cut applied to that
	// contact form, so "@acme/jane@example.com" is "jane" in both. Each step is
	// computed once and named by an inline alias (ownerRawAlias,
	// ownerContactAlias); the keys are bound once, then the email pattern.
	raw := "(lower(multiIf(" + strings.Join(parts, ", ") + ", '')) AS " + ownerRawAlias + ")"
	contact := "(if(startsWith(" + raw + ", '@'), arrayElement(splitByChar('/', substring(" + ownerRawAlias + ", 2)), -1), " +
		ownerRawAlias + ") AS " + ownerContactAlias + ")"
	expr := "if(match(" + contact + ", ?), arrayElement(splitByChar('@', " + ownerContactAlias + "), 1), " + ownerContactAlias + ")"
	return expr, append(args, ownerEmailRE)
}

// ownerRawAlias names the raw tag owner inside ownerTagExpr. An owner
// expression appears at most once per query, so the alias never collides.
const ownerRawAlias = "vg_owner_raw"

// ownerContactAlias names ownerTagExpr's OwnerContact step.
const ownerContactAlias = "vg_owner_contact"

// ownerNormAlias names the normalised tag owner inside ownerCandidateCond.
const ownerNormAlias = "vg_owner_norm"

// listKeys builds the page-key SELECT (type, id, synced_at of the current
// versions) and its args: the predicates over the key source, the keyset
// cursor of the sort, the order and the limit.
//
// The key source is the FINAL table, except where a narrower one exists: an
// explicit id set or an indexed predicate is read by argMax over just those
// ids (a filtered FINAL would scan the table, CLAUDE.md), and a derived-score
// floor reads the derivations view.
func listKeys(f Filter, limit int, scan bool) (string, []any, error) {
	preds := listPreds(f)
	var conds, idWhere, keyWhere []string
	var args, idArgs, keyArgs []any
	for _, p := range preds {
		conds = append(conds, p.cond)
		args = append(args, p.args...)
		if p.key != "" {
			keyWhere = append(keyWhere, p.key)
			keyArgs = append(keyArgs, p.args...)
		}
		if p.index != "" {
			idWhere = append(idWhere, "id IN ("+fmt.Sprintf(indexedAssetIDs, p.index)+")")
			idArgs = append(idArgs, p.indexArgs...)
		}
	}
	if len(f.IDIn) > 0 {
		ph, ids := dbutil.CHIn(f.IDIn)
		idWhere = append([]string{"id IN (" + ph + ")"}, idWhere...)
		idArgs = append(ids, idArgs...)
	}
	// The Assets page's filters off the sort key, and the environment scan,
	// select their keys by argMax over the columns they filter and sort on,
	// then hydrate the page by id (CLAUDE.md: LIMIT bounds a result set, not
	// an aggregation). The FINAL key read stays for the filters that had it
	// before them and for those on the type alone (pageFilter).
	argMaxKeys := len(idWhere) > 0 || scan || pageFilter(f)
	if argMaxKeys && f.MinScore == 0 {
		// The key predicates go first and bind first: they prune the stored
		// rows the group reads, so the default page (kind=resource) reads the
		// resource types' rows, never the whole table.
		idWhere = append(keyWhere, idWhere...)
		idArgs = append(keyArgs, idArgs...)
		if len(idWhere) == 0 {
			idWhere = []string{"1"}
		}
	}

	version, from := "synced_at", "assets FINAL"
	switch {
	case f.MinScore > 0:
		// The derived score lives in the view, so the id restriction is one
		// more predicate on it.
		from = "asset_current_with_derivations"
		conds = append(conds, idWhere...)
		args = append(args, idArgs...)
	case len(idWhere) > 0:
		// Its placeholders come first in the text, so its args are bound first.
		version, from = "latest_synced_at", "("+fmt.Sprintf(assetKeysWhere, strings.Join(idWhere, " AND "))+")"
		args = append(idArgs, args...)
	}
	keys := "SELECT type, id, " + version + " FROM " + from
	if f.Sort == SortStoredRisk {
		keys = storedRiskKeys(version, from)
	}
	query := keys + " WHERE " + strings.Join(conds, " AND ")

	if f.Sort == SortStoredRisk {
		offset, err := decodeOffsetCursor(f.Cursor)
		if err != nil {
			return "", nil, err
		}
		return query + storedRiskOrder + " LIMIT ? OFFSET ?", append(args, limit, offset), nil
	}
	query, args, err := withCursor(query, args, f)
	if err != nil {
		return "", nil, err
	}
	order := " ORDER BY last_seen DESC, id ASC"
	if f.Sort == SortName {
		order = " ORDER BY name ASC, id ASC"
	}
	return query + order + " LIMIT ?", append(args, limit), nil
}

// withCursor adds f's keyset predicate to a key select.
func withCursor(query string, args []any, f Filter) (string, []any, error) {
	if f.Cursor == "" {
		return query, args, nil
	}
	cond, cursorArgs, err := cursorCond(f.Sort, f.Cursor)
	if err != nil {
		return "", nil, err
	}
	return query + " AND " + cond, append(args, cursorArgs...), nil
}

// pageFilter reports whether f uses a filter the Assets page added on a
// column outside the sort key, which is read through the argMax key select
// rather than the FINAL one. The kind and the name order are not: a kind is a
// predicate on type, which the primary key prunes under FINAL as well, so the
// default page (kind=resource) streams the resource types' rows through FINAL
// (on 3M rows: 0.85M rows read, 67 MiB peak, where the argMax group of the
// same rows held 125 MiB and the unpruned group 325 MiB).
func pageFilter(f Filter) bool {
	return len(f.Accounts) > 0 || len(f.Regions) > 0 || f.Term.Kind != SearchNone ||
		len(f.Tags) > 0 || f.Owner.Team != "" || f.Exposure != "" || f.SeenWithin > 0 ||
		f.Running.State != RunningAny
}

// cursorCond is the keyset predicate resuming after a cursor of sort.
func cursorCond(sort ListSort, cursor string) (string, []any, error) {
	if sort == SortName {
		name, id, err := decodeNameCursor(cursor)
		if err != nil {
			return "", nil, err
		}
		return "(name > ? OR (name = ? AND id > ?))", []any{name, name, id}, nil
	}
	ls, id, err := decodeCursor(cursor)
	if err != nil {
		return "", nil, err
	}
	// last_seen is DateTime64(9), but clickhouse-go binds a time.Time as a
	// seconds-precision DateTime: binding it would truncate the cursor's
	// nanoseconds, so every remaining row sharing the page's last second
	// (a whole sync batch) would compare below it and be skipped. The
	// cursor is bound as epoch nanoseconds instead.
	return "(last_seen < fromUnixTimestamp64Nano(toInt64(?)) OR (last_seen = fromUnixTimestamp64Nano(toInt64(?)) AND id > ?))",
		[]any{ls.UnixNano(), ls.UnixNano(), id}, nil
}

// listQuery builds the inventory page SQL and its args. It is separate from List
// so the query text is assertable without a database: listQuery is what
// TestAssetReadersApplyLiveness inspects across every filter combination,
// including the cursor path, where a WHERE-clause mistake produces
// `assets FINAL AND (...)` on every page but the first.
func listQuery(f Filter) (string, []any, error) {
	return listQueryN(f, pageLimit(f.Limit), false)
}

// listQueryN is listQuery for n rows: a page, or the bounded scan a filter
// evaluated in Go reads (ListScan).
func listQueryN(f Filter, n int, scan bool) (string, []any, error) {
	keys, args, err := listKeys(f, n, scan)
	if err != nil {
		return "", nil, err
	}
	// Select page keys before hydrating wide metadata. Derived scores still
	// participate in filtering before LIMIT; both reads share a storage snapshot.
	page := selectAssetPage
	switch f.Sort {
	case SortName:
		page = selectAssetPageByName
	case SortStoredRisk:
		page = selectAssetPageByStoredRisk
	}
	return fmt.Sprintf(page, keys), args, nil
}

func pageLimit(limit int) int {
	if limit <= 0 || limit > assetPageLimit {
		return assetPageLimit
	}
	return limit
}

// MaxListScan bounds ListScan: the rows a filter evaluated in Go (the
// environment classifier) may read for one page.
const MaxListScan = 2000

// ListScan returns up to n assets matching f in its order, n at most
// MaxListScan, for a filter the caller applies in Go after the read.
func (r *CHRepo) ListScan(ctx context.Context, f Filter, n int) ([]Asset, error) {
	if n < 1 || n > MaxListScan {
		return nil, fmt.Errorf("ListScan: invalid read bounds")
	}
	query, args, err := listQueryN(f, n, true)
	if err != nil {
		return nil, err
	}
	assets, err := r.listRows(ctx, query, args)
	if err != nil {
		return nil, fmt.Errorf("ListScan: %w", err)
	}
	return assets, nil
}

// MatchingIDs returns the ids of up to limit assets matching f (its sort and
// cursor ignored), for a ranked order that intersects the finding store's
// ranking with the inventory filters. truncated is true when more match.
func (r *CHRepo) MatchingIDs(ctx context.Context, f Filter, limit int) ([]string, bool, error) {
	f.Cursor, f.Sort = "", SortLastSeen
	keys, args, err := listKeys(f, limit+1, false)
	if err != nil {
		return nil, false, err
	}
	qCtx, cancel := r.listContext(ctx)
	defer cancel()
	var ids []string
	err = r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				typ, id string
				at      time.Time
			)
			if err := rows.Scan(&typ, &id, &at); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, keys, args...)
	if err != nil {
		return nil, false, fmt.Errorf("MatchingIDs: %w", setLimitErr(err))
	}
	return ids[:min(len(ids), limit)], len(ids) > limit, nil
}

// listContext bounds one inventory read: the Go wait, and a server-side
// limit that kills the ClickHouse query rather than leaving it running.
//
// The running, exposure and owner filters are IN subqueries over graph_edges
// (the owner filter's is ownerDeclaredIDs), whose sets grow with the estate:
// a set past listSetRows ids or listSetBytes fails the read
// (set_overflow_mode throw, ErrFilterSetTooLarge) rather than holding memory
// without a bound, and never answers from a cut set.
func (r *CHRepo) listContext(ctx context.Context) (context.Context, context.CancelFunc) {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	return r.ch.WithQuerySettings(qCtx, listQuerySettings()), cancel
}

// listQuerySettings are listContext's server-side bounds.
func listQuerySettings() map[string]any {
	return map[string]any{
		"max_execution_time": 12, "max_rows_in_set": listSetRows, "max_bytes_in_set": listSetBytes,
		"set_overflow_mode": "throw",
	}
}

// Bounds of one IN set of an inventory read: listSetRows ids (the owner
// filter's declared assets, the running filter's workloads), and room in
// bytes for that many ids of the length assets have.
const (
	listSetRows  = 2_000_000
	listSetBytes = 256 << 20
)

func (r *CHRepo) listRows(ctx context.Context, query string, args []any) ([]Asset, error) {
	qCtx, cancel := r.listContext(ctx)
	defer cancel()
	var assets []Asset
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			a, err := scanAsset(rows)
			if err != nil {
				return err
			}
			assets = append(assets, a)
		}
		return rows.Err()
	}, query, args...)
	return assets, setLimitErr(err)
}

// chSetSizeLimitExceeded is ClickHouse's SET_SIZE_LIMIT_EXCEEDED: an IN set
// outgrew listSetBytes.
const chSetSizeLimitExceeded = 191

// setLimitErr marks a set-size overflow as ErrFilterSetTooLarge, so the
// caller can say which filters to narrow instead of failing opaquely. Any
// other error is returned as is.
func setLimitErr(err error) error {
	var exc *clickhouse.Exception
	if errors.As(err, &exc) && exc.Code == chSetSizeLimitExceeded {
		return fmt.Errorf("%w: %w", ErrFilterSetTooLarge, err)
	}
	return err
}
