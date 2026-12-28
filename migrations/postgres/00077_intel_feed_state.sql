-- +goose Up
CREATE TABLE intel_ct_scan_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    started_at timestamptz NOT NULL,
    completed_at timestamptz,
    known boolean NOT NULL DEFAULT false,
    reason text NOT NULL,
    domains text[] NOT NULL DEFAULT '{}'
);
CREATE TABLE kev_refresh_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    started_at timestamptz NOT NULL,
    last_success_at timestamptz,
    known boolean NOT NULL DEFAULT false
);

-- +goose Down
DROP TABLE kev_refresh_state;
DROP TABLE intel_ct_scan_state;
