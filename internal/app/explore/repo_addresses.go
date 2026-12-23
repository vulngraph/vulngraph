package explore

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// addressesByIDs reads the network address of live assets. argMax, not FINAL,
// for the same reason as seedByIDs: a filtered FINAL would full-scan assets.
// Var, not const, only because asset.InventoryReadCond is a package var.
var addressesByIDs = `SELECT id, argMax(public_ip, synced_at), argMax(domain, synced_at)
	FROM assets WHERE id IN (%s) AND ` + asset.InventoryReadCond + ` GROUP BY id LIMIT ?`

// Addresses returns the public IP and domain of the given asset ids. Ids that
// are not live assets (packages, repos, retired rows) are absent from the map.
func (r *CHRepo) Addresses(ctx context.Context, ids []string) (map[string]Address, error) {
	out := make(map[string]Address, len(ids))
	for start := 0; start < len(ids); start += idChunkSize {
		chunk := ids[start:min(start+idChunkSize, len(ids))]
		if err := r.addressesChunk(ctx, chunk, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *CHRepo) addressesChunk(ctx context.Context, ids []string, out map[string]Address) error {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	ph, args := dbutil.CHIn(ids)
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			var a Address
			if err := rows.Scan(&id, &a.PublicIP, &a.Domain); err != nil {
				return fmt.Errorf("scan address: %w", err)
			}
			out[id] = a
		}
		return nil
	}, fmt.Sprintf(addressesByIDs, ph), append(args, len(ids))...)
	if err != nil {
		return fmt.Errorf("Addresses: %w", err)
	}
	return nil
}
