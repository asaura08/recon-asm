-- A preflight plan is only a short-lived authorization snapshot. Keep its
-- persisted state aligned with its deadline even when no execution is tried.
UPDATE scan_plans
   SET state = 'expired'
 WHERE state = 'ready' AND expires_at <= now();
