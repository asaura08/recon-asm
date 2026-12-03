-- Earlier workers recorded intentional policy skips as successful jobs. Keep
-- the durable queue history honest so operators can distinguish execution
-- from a no-op caused by an empty reviewed-template allowlist.
ALTER TABLE jobs DISABLE TRIGGER jobs_validate_transition;

WITH skipped AS (
    SELECT DISTINCT ON (ja.job_id) ja.job_id
      FROM job_attempts ja
     WHERE ja.metrics ->> 'skipped' = 'empty_allowlist'
     ORDER BY ja.job_id, ja.attempt DESC
)
UPDATE jobs j
   SET state = 'noop'
  FROM skipped s
 WHERE j.id = s.job_id
   AND j.state = 'succeeded'
   AND j.stage = 'nuclei_scan';

ALTER TABLE jobs ENABLE TRIGGER jobs_validate_transition;
