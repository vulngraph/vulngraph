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
// wrote (packageSourceProviders) and when it wrote it, and the latest registry
// listing of an image with the push time it reported. A carried row names its
// source's time (provider_as_of, in_registry_as_of); a source's own row is as
// of its last_seen. Aggregated per id (argMax, ties broken by the value
// itself), never FINAL.
var carriedFactsByIDs = `SELECT id,
 argMaxIf(provider, (provider_at, provider), sourced) AS last_provider,
 maxIf(provider_at, sourced) AS last_provider_at,
 maxIf(listed_at, listed) AS last_listed_at,
 argMaxIf(pushed_at, (listed_at, pushed_at), listed) AS last_pushed_at
FROM (
 SELECT id, provider,
  provider IN (` + quotedCSV(packageSourceProviders) + `) AS sourced,
  if(JSONExtractString(metadata, 'provider_as_of') != '',
     parseDateTime64BestEffortOrZero(JSONExtractString(metadata, 'provider_as_of'), 9),
     toDateTime64(last_seen, 9)) AS provider_at,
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
// slot, so a merely busy cluster rarely writes a row without its carried
// facts.
const carriedFactsTimeout = 60 * time.Second

func (r *CHRepo) carriedFactsBatch(ctx context.Context, ids []string, out map[string]CarriedFacts) error {
	qCtx, cancel := context.WithTimeout(ctx, carriedFactsTimeout)
	defer cancel()
	keys, args := dbutil.CHIn(ids)
	return r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, provider, pushedAt string
			var providerAt, listedAt time.Time
			if err := rows.Scan(&id, &provider, &providerAt, &listedAt, &pushedAt); err != nil {
				return fmt.Errorf("scan carried facts: %w", err)
			}
			out[id] = CarriedFacts{Provider: Provider(provider), ProviderAt: providerAt, RegistryListedAt: listedAt, PushedAt: pushedAt}
		}
		return rows.Err()
	}, fmt.Sprintf(carriedFactsByIDs, keys), args...)
}
