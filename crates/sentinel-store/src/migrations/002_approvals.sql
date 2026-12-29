-- 0 asks nobody, 1 not asked yet, 2 waits for an answer, 3 approved, 4 refused, 5 nobody answered in time.
ALTER TABLE jobs ADD COLUMN approval INTEGER NOT NULL DEFAULT 0 CHECK(approval BETWEEN 0 AND 5);
CREATE INDEX jobs_to_approve ON jobs(tenant_id, repo_id) WHERE approval = 2;
-- 1 once a job of the run has asked: how long the run took then says how long somebody thought, and is compared with none.
ALTER TABLE runs ADD COLUMN held INTEGER NOT NULL DEFAULT 0 CHECK(held IN (0, 1));

-- What a job asks before it goes on, and the last answer. When it asks anew the answer before goes; the audit keeps who
-- gave it. due_ms is there while the question is open.
CREATE TABLE approvals(
    job_id BLOB PRIMARY KEY NOT NULL REFERENCES jobs(id),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    ask TEXT NOT NULL CHECK(length(ask) BETWEEN 1 AND 200),
    by_admins INTEGER NOT NULL CHECK(by_admins IN (0, 1)),
    not_author INTEGER NOT NULL CHECK(not_author IN (0, 1)),
    wait_ms INTEGER NOT NULL CHECK(wait_ms > 0),
    asked_ms INTEGER,
    due_ms INTEGER,
    user_id BLOB CHECK(user_id IS NULL OR length(user_id) = 16),
    answered_ms INTEGER,
    reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 500)
) WITHOUT ROWID;
CREATE INDEX approvals_due ON approvals(due_ms) WHERE due_ms IS NOT NULL;

-- SQLite cannot change a CHECK, so the table is made again. Action 4 lets a job go on that asked, 5 refuses it.
CREATE TABLE operation_audit_new(
    -- Counted per organization: a number they all shared would tell each how much the others do.
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    seq INTEGER NOT NULL CHECK(seq > 0),
    at_ms INTEGER NOT NULL,
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 5),
    target BLOB NOT NULL CHECK(length(target) = 16),
    actor_user_id BLOB CHECK(actor_user_id IS NULL OR length(actor_user_id) = 16),
    via INTEGER NOT NULL CHECK(via IN (0, 1, 2, 3)),
    grant_id BLOB CHECK(grant_id IS NULL OR length(grant_id) = 16),
    client_id TEXT CHECK(client_id IS NULL OR length(client_id) BETWEEN 1 AND 64),
    CHECK((via = 3) = (grant_id IS NOT NULL)),
    CHECK((via = 0) = (actor_user_id IS NULL)),
    PRIMARY KEY(tenant_id, seq)
) WITHOUT ROWID;
INSERT INTO operation_audit_new(tenant_id, seq, at_ms, action, target, actor_user_id, via, grant_id, client_id)
    SELECT tenant_id, seq, at_ms, action, target, actor_user_id, via, grant_id, client_id FROM operation_audit;
DROP TABLE operation_audit;
ALTER TABLE operation_audit_new RENAME TO operation_audit;
CREATE TRIGGER operation_audit_immutable BEFORE UPDATE ON operation_audit BEGIN
    SELECT RAISE(ABORT, 'audit records are append-only');
END;
CREATE TRIGGER operation_audit_undeletable BEFORE DELETE ON operation_audit BEGIN
    SELECT RAISE(ABORT, 'audit records are append-only');
END;
