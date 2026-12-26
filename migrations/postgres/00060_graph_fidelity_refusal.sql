-- +goose Up
-- The graph fidelity gate's pending refusal (graphstore fidelity.go, case 4):
-- the refused load-set shape, its decline streak and when the refusal episode
-- began. It lived in a file beside the graph snapshot, which a replacement
-- task does not inherit, so a crash between a refusal and its repeat restarted
-- the repeat clock. One row at most: no row means nothing is pending.
CREATE TABLE graph_fidelity_refusal (
    id             smallint    PRIMARY KEY CHECK (id = 1),
    assets         integer     NOT NULL,
    total_edges    integer     NOT NULL,
    edges_by_type  jsonb       NOT NULL,
    decline_streak integer     NOT NULL,
    refused_at     timestamptz NOT NULL,
    reason         text        NOT NULL,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE graph_fidelity_refusal;
