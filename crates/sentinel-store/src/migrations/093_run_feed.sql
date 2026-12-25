-- The run feed: one ordered page over every repository a person may read.

-- A run's state, kept beside it so a listing neither reads the run's jobs nor walks past the runs of another state.
-- Codes as in jobs.state_code, with 0 for a run no job of which has started and 1 for one under way. The triggers
-- hold it to what `sentinel_core::aggregate` says of the run's jobs.
ALTER TABLE runs ADD COLUMN state INTEGER NOT NULL DEFAULT 0
    CHECK(state IN (0, 1, 16, 17, 18, 19, 20, 21));
UPDATE runs SET state = a.state FROM (
    SELECT run_id, CASE
        WHEN MIN(state_code) < 16 THEN MAX(state_code BETWEEN 2 AND 15 OR state_code IN (16, 18, 19, 20, 21))
        WHEN MIN(state_code) = 17 AND MAX(state_code) = 17 THEN 17
        ELSE MAX(CASE state_code WHEN 17 THEN 16 ELSE state_code END) END AS state
    FROM jobs GROUP BY run_id) AS a
WHERE runs.id = a.run_id;
CREATE INDEX runs_by_state ON runs(tenant_id, repo_id, state, created_ms);

-- A job that starts puts its run under way whatever the other jobs do, so only a job that stops reads them.
CREATE TRIGGER run_state_started AFTER UPDATE OF state_code ON jobs
WHEN NEW.state_code BETWEEN 2 AND 15 AND OLD.state_code NOT BETWEEN 2 AND 15 BEGIN
    UPDATE runs SET state = 1 WHERE id = NEW.run_id AND state != 1;
END;
CREATE TRIGGER run_state_settled AFTER UPDATE OF state_code ON jobs
WHEN NEW.state_code != OLD.state_code AND NEW.state_code NOT BETWEEN 2 AND 15
    AND MAX(NEW.state_code, OLD.state_code) > 1 BEGIN
    UPDATE runs SET state = a.state FROM (
        SELECT CASE
            WHEN MIN(state_code) < 16 THEN MAX(state_code BETWEEN 2 AND 15 OR state_code IN (16, 18, 19, 20, 21))
            WHEN MIN(state_code) = 17 AND MAX(state_code) = 17 THEN 17
            ELSE MAX(CASE state_code WHEN 17 THEN 16 ELSE state_code END) END AS state
        FROM jobs WHERE run_id = NEW.run_id) AS a
    WHERE runs.id = NEW.run_id AND runs.state != a.state;
END;
CREATE TRIGGER run_state_added AFTER INSERT ON jobs
WHEN NEW.state_code > 1 OR (SELECT state FROM runs WHERE id = NEW.run_id) != 0 BEGIN
    UPDATE runs SET state = a.state FROM (
        SELECT CASE
            WHEN MIN(state_code) < 16 THEN MAX(state_code BETWEEN 2 AND 15 OR state_code IN (16, 18, 19, 20, 21))
            WHEN MIN(state_code) = 17 AND MAX(state_code) = 17 THEN 17
            ELSE MAX(CASE state_code WHEN 17 THEN 16 ELSE state_code END) END AS state
        FROM jobs WHERE run_id = NEW.run_id) AS a
    WHERE runs.id = NEW.run_id AND runs.state != a.state;
END;

-- What a webhook says its change is and who made it: the commit's subject line and author, or a pull request's title
-- and the login that opened it. Text for display, cut to length at intake; nothing decides on it.
ALTER TABLE webhook_deliveries ADD COLUMN subject TEXT
    CHECK(subject IS NULL OR length(subject) BETWEEN 1 AND 256);
ALTER TABLE webhook_deliveries ADD COLUMN author TEXT
    CHECK(author IS NULL OR length(author) BETWEEN 1 AND 128);
