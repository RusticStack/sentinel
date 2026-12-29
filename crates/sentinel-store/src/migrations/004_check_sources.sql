-- A newer run of its concurrency group took the place of the run, so that it was canceled says nothing about its commit.
ALTER TABLE runs ADD COLUMN replaced INTEGER NOT NULL DEFAULT 0 CHECK(replaced IN (0, 1));

-- When GitHub says the pull request was as the event tells it. Events arrive in any order.
ALTER TABLE pr_deliveries ADD COLUMN updated_ms INTEGER;
CREATE INDEX pr_deliveries_by_number ON pr_deliveries(repo_id, number);

-- The event a check is of: the delivery, or the run where there was none.
ALTER TABLE check_publications ADD COLUMN event BLOB CHECK(event IS NULL OR length(event) = 16);
-- What the check would say by itself, while it says what another one of the name decides.
ALTER TABLE check_publications ADD COLUMN own_status TEXT;
ALTER TABLE check_publications ADD COLUMN own_conclusion TEXT;
ALTER TABLE check_publications ADD COLUMN own_title TEXT;
ALTER TABLE check_publications ADD COLUMN own_summary TEXT;
-- 1: it says nothing where another event speaks.
ALTER TABLE check_publications ADD COLUMN yields INTEGER NOT NULL DEFAULT 0 CHECK(yields IN (0, 1));
UPDATE check_publications SET
    event = COALESCE(delivery_id, (SELECT COALESCE(p.delivery_id, p.run_id) FROM run_provenance p
        WHERE p.run_id = check_publications.run_id)),
    yields = EXISTS(SELECT 1 FROM webhook_deliveries d WHERE d.id = check_publications.delivery_id
        AND d.reason IN ('no_trigger', 'fork_pr'));

-- An event has a check for each of its pipelines that was refused.
DROP INDEX check_publications_delivery;
CREATE UNIQUE INDEX check_publications_delivery ON check_publications(delivery_id, name)
    WHERE delivery_id IS NOT NULL;
DROP INDEX check_publications_head;
CREATE INDEX check_publications_head ON check_publications(repo_id, head_sha, name, event);
CREATE INDEX check_publications_open ON check_publications(repo_id, head_sha, name)
    WHERE state != 1 OR status != 'completed';

-- The newest event of each branch ('ref:...'), pull request ('pull:7') and merge group ('group:...') on each commit it was
-- at. state: 2 it is there now, 1 it moved on or is gone, 0 the pull request was closed there. refuses: an event that did
-- not run says so for 1 the jobs of its refused pipelines, 2 every name on the commit.
CREATE TABLE check_sources(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    head_sha TEXT NOT NULL CHECK(length(head_sha) IN (40, 64)),
    source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 1100),
    event BLOB NOT NULL CHECK(length(event) = 16),
    at_ms INTEGER NOT NULL,
    state INTEGER NOT NULL CHECK(state IN (0, 1, 2)),
    refuses INTEGER NOT NULL DEFAULT 0 CHECK(refuses IN (0, 1, 2)),
    PRIMARY KEY(repo_id, head_sha, source),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE INDEX check_sources_of ON check_sources(repo_id, source, at_ms);
CREATE INDEX check_sources_here ON check_sources(repo_id, source) WHERE state = 2;
INSERT INTO check_sources(tenant_id, repo_id, head_sha, source, event, at_ms, state, refuses)
SELECT tenant_id, repo_id, head_sha, source, event, at_ms,
    CASE row_number() OVER (PARTITION BY repo_id, source ORDER BY at_ms DESC, event DESC) WHEN 1 THEN 2 ELSE 1 END,
    refuses
FROM (
    SELECT *, row_number() OVER (PARTITION BY repo_id, head_sha, source ORDER BY at_ms DESC, event DESC, refuses DESC) AS place
    FROM (
        SELECT c.tenant_id, c.repo_id, c.head_sha, c.event,
            CASE COALESCE(p.trigger, d.event)
                WHEN 'pull_request' THEN 'pull:' || COALESCE(p.pr_number, w.number)
                WHEN 'merge_group' THEN 'group:' || COALESCE(p.group_ref, m.head_ref, p.ref_name, '')
                ELSE 'ref:' || COALESCE(p.ref_name, d.ref_name, '') END AS source,
            COALESCE(d.received_ms, p.created_ms, c.created_ms) AS at_ms,
            CASE WHEN c.delivery_id IS NULL OR d.reason = 'no_trigger' THEN 0
                WHEN d.reason = 'pipelines_refused' THEN 1 ELSE 2 END AS refuses
        FROM check_publications c
        LEFT JOIN run_provenance p ON p.run_id = c.run_id
        LEFT JOIN webhook_deliveries d ON d.id = c.event
        LEFT JOIN pr_deliveries w ON w.delivery_id = d.id
        LEFT JOIN merge_deliveries m ON m.delivery_id = d.id
        WHERE c.event IS NOT NULL AND d.reason IS NOT 'fork_pr'
    ) WHERE source IS NOT NULL
) WHERE place = 1;
