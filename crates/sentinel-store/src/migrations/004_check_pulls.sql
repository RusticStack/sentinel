-- The run of its concurrency group that took the place of this one.
ALTER TABLE runs ADD COLUMN replaced_by BLOB CHECK(replaced_by IS NULL OR length(replaced_by) = 16);

-- When GitHub says the pull request was as the event tells it. Events arrive in any order.
ALTER TABLE pr_deliveries ADD COLUMN updated_ms INTEGER;
CREATE INDEX pr_deliveries_by_number ON pr_deliveries(repo_id, number);

-- The pull request a check is of, 0 for a merge group, -1 for a pull request from a fork, and its event: the delivery, or
-- the run where there was none.
ALTER TABLE check_publications ADD COLUMN pull INTEGER;
ALTER TABLE check_publications ADD COLUMN event BLOB CHECK(event IS NULL OR length(event) = 16);
ALTER TABLE check_publications ADD COLUMN event_ms INTEGER;
-- What the check would say by itself, while it says what another one of the name decides.
ALTER TABLE check_publications ADD COLUMN own_status TEXT;
ALTER TABLE check_publications ADD COLUMN own_conclusion TEXT;
ALTER TABLE check_publications ADD COLUMN own_title TEXT;
ALTER TABLE check_publications ADD COLUMN own_summary TEXT;
UPDATE check_publications SET (pull, event, event_ms) = (
    SELECT CASE WHEN p.trigger = 'pull_request' THEN p.pr_number WHEN p.trigger = 'merge_group' OR d.event = 'merge_group' THEN 0
            WHEN w.head_repo_id != b.forge_repo_id THEN -1 ELSE w.number END,
        COALESCE(c.delivery_id, p.delivery_id, c.run_id), COALESCE(d.received_ms, p.created_ms, c.created_ms)
    FROM check_publications c
    LEFT JOIN run_provenance p ON p.run_id = c.run_id
    LEFT JOIN webhook_deliveries d ON d.id = COALESCE(c.delivery_id, p.delivery_id)
    LEFT JOIN pr_deliveries w ON w.delivery_id = d.id
    LEFT JOIN source_bindings b ON b.repo_id = c.repo_id
    WHERE c.id = check_publications.id);

-- An event has a check for each of its pipelines that was refused.
DROP INDEX check_publications_head;
DROP INDEX check_publications_delivery;
CREATE UNIQUE INDEX check_publications_delivery ON check_publications(delivery_id, name)
    WHERE delivery_id IS NOT NULL;
CREATE INDEX check_publications_name ON check_publications(repo_id, head_sha, name, pull, event_ms);
CREATE INDEX check_publications_open ON check_publications(repo_id, head_sha, name)
    WHERE state != 1 OR status != 'completed';

-- The newest event of each pull request, and with number 0 of the merge group of each commit; two when they happened in
-- one second. event_ms is that of its checks, at_ms when the pull request was last known to be at the commit. refuses: an
-- event that did not run says so for 1 the jobs of its refused pipelines, 2 every name of pull requests on the commit. A
-- closed one is kept for as long as events can be late.
CREATE TABLE check_pulls(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    number INTEGER NOT NULL CHECK(number >= 0),
    event BLOB NOT NULL CHECK(length(event) = 16),
    head_sha TEXT NOT NULL CHECK(length(head_sha) IN (40, 64)),
    at_ms INTEGER NOT NULL,
    event_ms INTEGER NOT NULL,
    refuses INTEGER NOT NULL DEFAULT 0 CHECK(refuses IN (0, 1, 2)),
    closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0, 1)),
    PRIMARY KEY(repo_id, number, event),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE INDEX check_pulls_head ON check_pulls(repo_id, head_sha) WHERE closed = 0;
CREATE INDEX check_pulls_closed ON check_pulls(at_ms) WHERE closed = 1;
INSERT INTO check_pulls(tenant_id, repo_id, number, event, head_sha, at_ms, event_ms, refuses)
SELECT tenant_id, repo_id, pull, event, head_sha, event_ms, event_ms, refuses
FROM (
    SELECT c.*, CASE WHEN c.delivery_id IS NULL OR c.conclusion = 'neutral' THEN 0
            WHEN d.reason = 'pipelines_refused' THEN 1 ELSE 2 END AS refuses,
        row_number() OVER (PARTITION BY c.repo_id, c.pull, CASE c.pull WHEN 0 THEN c.head_sha END
            ORDER BY c.event_ms DESC, c.event DESC, c.delivery_id IS NULL) AS place
    FROM check_publications c LEFT JOIN webhook_deliveries d ON d.id = c.delivery_id
    WHERE c.pull >= 0
) WHERE place = 1;
