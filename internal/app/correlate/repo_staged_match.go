package correlate

import (
	"context"
	"fmt"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// StageReferencing adds the rows of the given types whose latest observation
// names one of ref.ids. Each query aggregates every row of those types on the
// server and returns only the rows selected.
func (r *CHRepo) StageReferencing(ctx context.Context, view stagedView, types []string, ref stagedReference) error {
	snapshot, ok := view.(*stagedFile)
	if !ok {
		return fmt.Errorf("StageReferencing: unsupported snapshot %T", view)
	}
	if len(types) == 0 || len(ref.ids) == 0 {
		return nil
	}
	if ref.kind == refDNSValue {
		return r.stageDNSTargets(ctx, snapshot, types, ref.ids)
	}
	snapshot.stats.SourceComplete = false
	placeholders, typeArgs := dbutil.CHIn(types)
	for ids := ref.ids; len(ids) > 0; {
		n, err := stagedIDBatch(ids)
		if err != nil {
			return fmt.Errorf("StageReferencing: %w", err)
		}
		cond, condArgs, err := stagedReferenceCond(ref.kind, ref.keys, ids[:n])
		if err != nil {
			return fmt.Errorf("StageReferencing: %w", err)
		}
		args := append(append(append([]any{}, metadataKeyArgs...), typeArgs...), condArgs...)
		query := fmt.Sprintf(loadStagedReferencingQuery(types), metadataKeyPlaceholders, placeholders, cond)
		if err := r.stageSource(ctx, snapshot, query, args, snapshot.appendDistinct); err != nil {
			return err
		}
		ids = ids[n:]
	}
	snapshot.stats.SourceComplete = true
	return nil
}

// stageDNSTargets adds the rows of the given types that carry one of the
// dnsTargetKeys: their IDs first, from two narrow columns, then the rows.
func (r *CHRepo) stageDNSTargets(ctx context.Context, snapshot *stagedFile, types, keys []string) error {
	snapshot.stats.SourceComplete = false
	placeholders, typeArgs := dbutil.CHIn(types)
	seen := make(map[string]bool)
	var ids []string
	for len(keys) > 0 {
		n, err := stagedIDBatch(keys)
		if err != nil {
			return fmt.Errorf("stageDNSTargets: %w", err)
		}
		keyPlaceholders, keyArgs := dbutil.CHIn(keys[:n])
		args := append(append(append([]any{}, typeArgs...), keyArgs...), keyArgs...)
		qctx, cancel := context.WithTimeout(ctx, loadViewTimeout)
		snapshot.stats.SourceQueries++
		err = r.ch.Select(qctx, func(rows driver.Rows) error {
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return err
				}
				if !seen[id] {
					seen[id] = true
					ids = append(ids, id)
				}
			}
			return rows.Err()
		}, fmt.Sprintf(selectDNSTargetIDs, placeholders, keyPlaceholders), args...)
		cancel()
		if err != nil {
			return fmt.Errorf("stageDNSTargets: %w", err)
		}
		keys = keys[n:]
	}
	if len(ids) == 0 {
		snapshot.stats.SourceComplete = true
		return nil
	}
	return r.StageRows(ctx, snapshot, types, ids)
}

// stagedReferenceCond returns the condition for one reference kind over the
// given context IDs, with its arguments in placeholder order.
func stagedReferenceCond(kind stagedRefKind, keys, ids []string) (string, []any, error) {
	placeholders, idArgs := dbutil.CHIn(ids)
	template := stagedRefListCond
	switch kind {
	case refPodServiceAccount:
		return fmt.Sprintf(stagedRefPodServiceAccountCond, placeholders), idArgs, nil
	case refAccount:
		return fmt.Sprintf(stagedRefAccountCond, placeholders), idArgs, nil
	case refValue:
		template = stagedRefValueCond
	case refList:
	default:
		return "", nil, fmt.Errorf("reference kind %d has no source condition", kind)
	}
	if len(keys) == 0 {
		return "", nil, fmt.Errorf("reference kind %d names no metadata key", kind)
	}
	conds := make([]string, 0, len(keys))
	var args []any
	for _, key := range keys {
		conds = append(conds, fmt.Sprintf(template, placeholders))
		args = append(args, key)
		args = append(args, idArgs...)
		args = append(args, key, key)
	}
	return "(" + strings.Join(conds, " OR ") + ")", args, nil
}
