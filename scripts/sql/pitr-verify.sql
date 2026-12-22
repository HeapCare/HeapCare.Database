-- Synthetic PITR verification query for HeapCare M37 non-destructive PITR rehearsal.
-- Asserts that pre-target synthetic rows exist, post-target rows do not exist,
-- and the recovered cluster has completed promotion out of recovery mode.

SELECT
  NOT pg_is_in_recovery() AS is_promoted,
  count(*) FILTER (WHERE id IN (1, 2) AND phase IN ('pre-target-marker', 'at-or-before-target-marker')) AS expected_pre_target_rows,
  count(*) FILTER (WHERE id = 3 OR phase = 'post-target-marker') AS unexpected_post_target_rows
FROM pitr_probe;
