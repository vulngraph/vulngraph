-- +goose Up
-- Alert channel owner scopes in the canonical owner key (asset.NormalizeOwner):
-- trimmed and lower-cased, "@org/team" reduced to the team, a user handle
-- without its "@", and an email reduced to its local part; blanks dropped and
-- duplicates folded, first occurrence kept. Routing compares canonical keys on
-- both sides, so this only makes the stored scope read as it routes.
UPDATE alert_channels c
SET owner_teams = k.keys, updated_at = now()
FROM (
    SELECT id, coalesce(array_agg(key ORDER BY first_at), '{}') AS keys
    FROM (
        SELECT id, key, min(ord) AS first_at
        FROM (
            SELECT ch.id, t.ord,
                   CASE
                       WHEN l.v LIKE '@%' THEN regexp_replace(substr(l.v, 2), '^.*/', '')
                       WHEN l.v ~ '^[^@/\s]+@[^@/\s]+\.[^@/\s]+$' THEN split_part(l.v, '@', 1)
                       ELSE l.v
                   END AS key
            FROM alert_channels ch
            CROSS JOIN LATERAL unnest(ch.owner_teams) WITH ORDINALITY AS t(raw, ord)
            CROSS JOIN LATERAL (SELECT lower(btrim(t.raw, E' \t\r\n\f\v')) AS v) l
        ) normalised
        WHERE key <> ''
        GROUP BY id, key
    ) deduped
    GROUP BY id
) k
WHERE c.id = k.id AND c.owner_teams IS DISTINCT FROM k.keys;

-- +goose Down
-- Nothing to restore: the canonical keys route under the earlier code too
-- wherever the finding's owner is stored in the same form.
SELECT 1;
