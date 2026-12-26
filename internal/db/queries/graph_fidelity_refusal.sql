-- name: GetGraphFidelityRefusal :one
-- The pending fidelity-gate refusal. pgx.ErrNoRows when none is pending.
SELECT assets, total_edges, edges_by_type, decline_streak, refused_at, reason
FROM graph_fidelity_refusal WHERE id = 1;

-- name: SetGraphFidelityRefusal :exec
INSERT INTO graph_fidelity_refusal (id, assets, total_edges, edges_by_type, decline_streak, refused_at, reason, updated_at)
VALUES (1, @assets, @total_edges, @edges_by_type, @decline_streak, @refused_at, @reason, now())
ON CONFLICT (id) DO UPDATE SET
    assets = EXCLUDED.assets,
    total_edges = EXCLUDED.total_edges,
    edges_by_type = EXCLUDED.edges_by_type,
    decline_streak = EXCLUDED.decline_streak,
    refused_at = EXCLUDED.refused_at,
    reason = EXCLUDED.reason,
    updated_at = now();

-- name: ClearGraphFidelityRefusal :exec
DELETE FROM graph_fidelity_refusal WHERE id = 1;
