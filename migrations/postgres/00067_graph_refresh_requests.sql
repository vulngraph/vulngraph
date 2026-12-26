-- +goose Up
-- The graph engine's refresh counters (internal/jobs/engine_refresh.go). A
-- full correlate sweep increments requested, a partial correlate
-- partial_requested, where a graph_rebuild job used to be enqueued. Every
-- engine process polls the row: a full request syncs at once, partial requests
-- at most once per GRAPH_PARTIAL_REFRESH_INTERVAL. So any number of engine
-- replicas, in any process, follow the same requests without a job for each.
CREATE TABLE graph_refresh_requests (
    id                smallint    PRIMARY KEY CHECK (id = 1),
    requested         bigint      NOT NULL DEFAULT 0,
    partial_requested bigint      NOT NULL DEFAULT 0,
    requested_at      timestamptz
);

INSERT INTO graph_refresh_requests (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- One row per engine replica: the full request number its last successful
-- sync covered, and when it last polled. A tracked resource refresh waits until
-- every replica seen recently covers its request.
CREATE TABLE graph_engine_replicas (
    engine_id text        PRIMARY KEY,
    covered   bigint      NOT NULL,
    seen_at   timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE graph_engine_replicas;
DROP TABLE graph_refresh_requests;
