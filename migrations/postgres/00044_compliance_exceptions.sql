-- +goose Up
-- A person's decision that one resource is intentionally out of one compliance
-- control's requirement (an ingress load balancer that is internet-facing by
-- design, an open-source repository that is public on purpose). While it has
-- not expired the control does not fail on that resource; the finding itself
-- is untouched. Every exception expires, so it is looked at again; the row is
-- kept after expiry so the control can say its exception lapsed. Created and
-- revoked only by a signed-in admin, each audited in audit_events.
CREATE TABLE compliance_exceptions (
    control_id  text        NOT NULL,
    resource_id text        NOT NULL,
    reason      text        NOT NULL,
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (control_id, resource_id)
);

-- +goose Down
DROP TABLE compliance_exceptions;
