-- What the interface shows of runs, jobs and workers without reading a log or a pipeline.
-- Nothing is backfilled: a run, delivery, attempt or repository from before this migration keeps NULL in the new columns
-- and has no failure and no daily row, which every reader answers as "unknown".

-- When the first job of the run got a worker, when its last job ended, when a finished run was last put back to work,
-- and the median length of the runs before it that it can be compared with. Times are on the clock of the job's own.
ALTER TABLE runs ADD COLUMN started_ms INTEGER;
ALTER TABLE runs ADD COLUMN finished_ms INTEGER;
ALTER TABLE runs ADD COLUMN rerun_ms INTEGER;
ALTER TABLE runs ADD COLUMN usual_ms INTEGER CHECK(usual_ms IS NULL OR usual_ms >= 0);
-- The trigger of the run's provenance, repeated because the index below needs it beside the run's state.
ALTER TABLE runs ADD COLUMN trigger TEXT;
ALTER TABLE jobs ADD COLUMN usual_ms INTEGER CHECK(usual_ms IS NULL OR usual_ms >= 0);
-- The runs a new one is compared with: passed at the first try, without being asked for fresh execution.
CREATE INDEX runs_usual ON runs(tenant_id, repo_id, trigger, pipeline, finished_ms, created_ms)
    WHERE state = 16 AND rerun_ms IS NULL AND reuse_fresh = 0;

DROP TRIGGER run_state_started;
CREATE TRIGGER run_state_started AFTER UPDATE OF state_code ON jobs
WHEN NEW.state_code BETWEEN 2 AND 15 AND OLD.state_code NOT BETWEEN 2 AND 15 BEGIN
    UPDATE runs SET state = 1, started_ms = COALESCE(started_ms, NEW.leased_ms)
    WHERE id = NEW.run_id AND (state != 1 OR started_ms IS NULL);
END;
DROP TRIGGER run_state_settled;
CREATE TRIGGER run_state_settled AFTER UPDATE OF state_code ON jobs
WHEN NEW.state_code != OLD.state_code AND NEW.state_code NOT BETWEEN 2 AND 15
    AND MAX(NEW.state_code, OLD.state_code) > 1 BEGIN
    UPDATE runs SET state = a.state,
        started_ms = CASE WHEN a.state = 0 OR (a.state = 1 AND runs.state > 1) THEN NULL ELSE started_ms END,
        finished_ms = CASE WHEN a.state > 1 THEN a.ended_ms END
    FROM (
        SELECT CASE
            WHEN MIN(state_code) < 16 THEN MAX(state_code BETWEEN 2 AND 15 OR state_code IN (16, 18, 19, 20, 21))
            WHEN MIN(state_code) = 17 AND MAX(state_code) = 17 THEN 17
            ELSE MAX(CASE state_code WHEN 17 THEN 16 ELSE state_code END) END AS state,
            MAX(terminal_ms) AS ended_ms
        FROM jobs WHERE run_id = NEW.run_id) AS a
    WHERE runs.id = NEW.run_id AND runs.state != a.state;
END;

-- The account a webhook names as its sender, kept with the runs it made so that a person linked to that account finds them.
ALTER TABLE webhook_deliveries ADD COLUMN sender_id INTEGER CHECK(sender_id IS NULL OR sender_id > 0);
ALTER TABLE run_provenance ADD COLUMN sender_id INTEGER;
CREATE INDEX provenance_by_sender ON run_provenance(tenant_id, repo_id, sender_id, created_ms)
    WHERE sender_id IS NOT NULL;
CREATE INDEX provenance_by_actor ON run_provenance(tenant_id, repo_id, actor_user_id, created_ms)
    WHERE actor_user_id IS NOT NULL;
-- Runs of a branch itself: a pull request and a merge group are recorded under their base branch.
CREATE INDEX provenance_by_branch ON run_provenance(tenant_id, repo_id, ref_name, created_ms)
    WHERE trigger NOT IN ('pull_request', 'merge_group');
-- As the newest webhook named it; NULL for a repository no webhook has spoken of.
ALTER TABLE repos ADD COLUMN default_branch TEXT
    CHECK(default_branch IS NULL OR length(default_branch) BETWEEN 1 AND 512);

-- Why an attempt failed, as its log says it, written once when the log has been read. `body` is the answer's own JSON.
-- It is log text, so it goes when the log goes.
CREATE TABLE attempt_failures(
    run_id BLOB NOT NULL REFERENCES runs(id),
    attempt_id BLOB NOT NULL CHECK(length(attempt_id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    body TEXT NOT NULL CHECK(length(body) BETWEEN 2 AND 16384),
    PRIMARY KEY(run_id, attempt_id)
) WITHOUT ROWID;
CREATE TRIGGER attempt_failure_expired AFTER UPDATE OF log_expired_ms ON attempts
WHEN NEW.log_expired_ms IS NOT NULL AND OLD.log_expired_ms IS NULL BEGIN
    DELETE FROM attempt_failures
    WHERE attempt_id = NEW.id AND run_id = (SELECT run_id FROM jobs WHERE id = NEW.job_id);
END;

-- What a worker ran in a stretch of time; the attempts it still holds have an index of their own.
CREATE INDEX attempts_released_by_worker ON attempts(worker_id, released_ms) WHERE released_ms IS NOT NULL;

-- One row per repository, pipeline and past UTC day (days since 1970) with a finished run of the default branch.
CREATE TABLE repo_days(
    repo_id BLOB NOT NULL REFERENCES repos(id),
    pipeline TEXT NOT NULL,
    day INTEGER NOT NULL,
    median_ms INTEGER,
    passed INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    PRIMARY KEY(repo_id, pipeline, day)
) WITHOUT ROWID;
CREATE INDEX repo_days_by_day ON repo_days(day);
