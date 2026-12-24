-- +goose Up
-- A person's decision that one resource is intentionally out of what one check
-- requires for one compliance control (an ingress load balancer that is
-- internet-facing by design, an open-source repository that is public on
-- purpose). Keyed on the check too, so the mark never covers a different
-- failure of the same resource. While it has not expired the check does not
-- fail the control on that resource; the finding itself is untouched. Every
-- exception expires, after which it no longer applies; revoking deletes it.
-- Created and revoked only by a signed-in admin, each audited in audit_events.
-- Re-marking keeps created_by and created_at.
CREATE TABLE compliance_exceptions (
    control_id  text        NOT NULL,
    check_id    text        NOT NULL,
    resource_id text        NOT NULL,
    reason      text        NOT NULL,
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (control_id, check_id, resource_id)
);

-- +goose Down
DROP TABLE compliance_exceptions;
