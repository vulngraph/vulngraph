package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// carriedFactsByIDs reads, per id, the facts a write that does not know them
// must not erase (Service.carryForward): the latest provider a package source
// wrote (packageSourceProviders), and the latest registry listing of an image
// with the push time it reported. A row carried forward names its listing's
// time in in_registry_as_of; a listing's own row is as of its last_seen.
// Aggregated per id (argMax, ties broken by the value itself), never FINAL.
var carriedFactsByIDs = `SELECT id,
 argMaxIf(provider, (synced_at, provider), provider IN (` + quotedCSV(packageSourceProviders) + `)) AS last_provider,
 maxIf(listed_at, listed) AS last_listed_at,
 argMaxIf(pushed_at, (listed_at, pushed_at), listed) AS last_pushed_at
FROM (
 SELECT id, provider, synced_at,
  JSONExtractString(metadata, 'in_registry') = 'true' AS listed,
  JSONExtractString(metadata, 'pushed_at') AS pushed_at,
  if(JSONExtractString(metadata, 'in_registry_as_of') != '',
     parseDateTime64BestEffortOrZero(JSONExtractString(metadata, 'in_registry_as_of'), 9),
     toDateTime64(last_seen, 9)) AS listed_at
 FROM assets WHERE type IN ('container_image', 'package') AND id IN (%s)
)
GROUP BY id`

// CarriedFacts returns the stored carried facts of the listed ids. An id with
// no stored row is absent from the map. Any failed batch fails the read.
func (r *CHRepo) CarriedFacts(ctx context.Context, ids []string) (map[string]CarriedFacts, error) {
	batches, err := dbutil.CHStringBatches(ids)
	if err != nil {
		return nil, fmt.Errorf("CarriedFacts: %w", err)
	}
	out := make(map[string]CarriedFacts, len(ids))
	for _, batch := range batches {
		if err := r.carriedFactsBatch(ctx, batch, out); err != nil {
			return nil, fmt.Errorf("CarriedFacts: %w", err)
		}
	}
	return out, nil
}

// carriedFactsTimeout bounds one batch, including its wait for a ClickHouse
// slot: a write must not fail because the cluster is merely busy, the way the
// write itself gets assetWriteBudget, but a read that cannot finish fails it.
const carriedFactsTimeout = 60 * time.Second

func (r *CHRepo) carriedFactsBatch(ctx context.Context, ids []string, out map[string]CarriedFacts) error {
	qCtx, cancel := context.WithTimeout(ctx, carriedFactsTimeout)
	defer cancel()
	keys, args := dbutil.CHIn(ids)
	return r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, provider, pushedAt string
			var listedAt time.Time
			if err := rows.Scan(&id, &provider, &listedAt, &pushedAt); err != nil {
				return fmt.Errorf("scan carried facts: %w", err)
			}
			out[id] = CarriedFacts{Provider: Provider(provider), RegistryListedAt: listedAt, PushedAt: pushedAt}
		}
		return rows.Err()
	}, fmt.Sprintf(carriedFactsByIDs, keys), args...)
}
