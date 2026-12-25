-- An attempt is over at `released_ms`: its job has an outcome, and nothing more is accepted from it. The machine may
-- still be putting away what it left, so the reservation ends separately, at `freed_ms`.
ALTER TABLE attempts ADD COLUMN freed_ms INTEGER;

DROP TRIGGER attempt_update;
UPDATE attempts SET freed_ms = released_ms WHERE released_ms IS NOT NULL;

DROP INDEX attempts_held_by_worker;
CREATE INDEX attempts_held_by_worker ON attempts(worker_id, cpu_millis, memory_bytes, disk_bytes)
    WHERE freed_ms IS NULL;
DROP INDEX attempts_held_by_repo;
CREATE INDEX attempts_held_by_repo ON attempts(tenant_id, repo_id, cpu_millis)
    WHERE freed_ms IS NULL;
DROP INDEX attempts_held_by_lease;
CREATE INDEX attempts_held_by_lease ON attempts(lease_until_ms) WHERE freed_ms IS NULL;

CREATE TRIGGER attempt_update BEFORE UPDATE ON attempts BEGIN
    SELECT RAISE(ABORT, 'attempt terms are immutable') WHERE
        NEW.id != OLD.id OR NEW.job_id != OLD.job_id OR NEW.fence != OLD.fence OR
        NEW.worker_id != OLD.worker_id OR NEW.cpu_millis != OLD.cpu_millis OR
        NEW.memory_bytes != OLD.memory_bytes OR NEW.disk_bytes != OLD.disk_bytes OR
        NEW.offered_ms != OLD.offered_ms OR
        (OLD.acked_ms IS NOT NULL AND NEW.acked_ms IS NOT OLD.acked_ms) OR
        (OLD.released_ms IS NOT NULL AND NEW.released_ms IS NOT OLD.released_ms) OR
        (OLD.freed_ms IS NOT NULL AND NEW.freed_ms IS NOT OLD.freed_ms) OR
        (NEW.freed_ms IS NOT NULL AND NEW.released_ms IS NULL) OR
        (OLD.freed_ms IS NOT NULL AND NEW.lease_until_ms != OLD.lease_until_ms) OR
        (OLD.summary IS NOT NULL AND OLD.freed_ms IS NOT NULL AND NEW.summary IS NOT OLD.summary) OR
        NEW.log_state < OLD.log_state OR
        (OLD.log_expired_ms IS NOT NULL AND NEW.log_expired_ms IS NOT OLD.log_expired_ms);
END;
