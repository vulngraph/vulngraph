-- +goose Up
-- The review queue's scan order (ListPendingReasoning): action class, then
-- how urgent the decision's finding is, then oldest first, so the scan cap
-- cuts the least urgent decisions rather than the oldest. queue_priority is
-- respond.QueuePriority of the finding when it was decided (must-fix, then
-- score band, then score); NULL (a row written before this column) is not
-- yet known and sorts ahead of every known one, so the next queue read
-- stamps it rather than the cap dropping it. scan_class_rank is the action
-- class order the scan and its cursor share.
ALTER TABLE reasoning_cache ADD COLUMN queue_priority integer;
ALTER TABLE reasoning_cache ADD COLUMN scan_class_rank smallint NOT NULL GENERATED ALWAYS AS (
    CASE plan_action_class
        WHEN 'isolate' THEN 0 WHEN 'destroy' THEN 1 WHEN 'remediate' THEN 2 WHEN 'modify' THEN 3
        WHEN 'observe' THEN 5 ELSE 4 END) STORED;

-- +goose Down
ALTER TABLE reasoning_cache DROP COLUMN scan_class_rank;
ALTER TABLE reasoning_cache DROP COLUMN queue_priority;
