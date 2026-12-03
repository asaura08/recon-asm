-- A schedule bucket or change event must only ever create one job, even after
-- the first job reaches a terminal state.  The original partial index only
-- protected concurrent active jobs and allowed a completed bucket to be
-- queued again on every scheduler tick.
DROP INDEX IF EXISTS jobs_one_active_dedupe_idx;
CREATE UNIQUE INDEX IF NOT EXISTS jobs_dedupe_key_uidx ON jobs(dedupe_key);
