-- +goose Up
-- What a code-fix link must remember to be checked again later (ADR 107): the
-- branch the pull request targeted, who opened it and when, and whether the
-- count of files outside the plan is a lower bound. One approved proposal
-- covers one pull request. Closed links stay in the tracking list so a reopened
-- pull request is seen.

ALTER TABLE code_fix_links
    ADD COLUMN base_ref           text        NOT NULL DEFAULT '',
    ADD COLUMN pr_created_at      timestamptz,
    ADD COLUMN pr_author          text        NOT NULL DEFAULT '',
    ADD COLUMN outside_incomplete boolean     NOT NULL DEFAULT false;

CREATE UNIQUE INDEX code_fix_links_proposal_uq ON code_fix_links (proposal_id) WHERE proposal_id IS NOT NULL;

DROP INDEX code_fix_links_track_idx;
CREATE INDEX code_fix_links_track_idx ON code_fix_links (last_polled_at NULLS FIRST)
    WHERE pr_state IN ('open', 'closed') OR (pr_state = 'merged' AND outcome <> 'fixed');

-- +goose Down
DROP INDEX code_fix_links_track_idx;
CREATE INDEX code_fix_links_track_idx ON code_fix_links (last_polled_at NULLS FIRST)
    WHERE pr_state = 'open' OR (pr_state = 'merged' AND outcome <> 'fixed');
DROP INDEX code_fix_links_proposal_uq;
ALTER TABLE code_fix_links
    DROP COLUMN outside_incomplete,
    DROP COLUMN pr_author,
    DROP COLUMN pr_created_at,
    DROP COLUMN base_ref;
