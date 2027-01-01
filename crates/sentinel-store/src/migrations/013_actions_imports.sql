-- Imports of a repository's secrets from GitHub Actions. An open one waits for the one workflow run of that repository that
-- may bring them; its row goes when the next one of the repository is opened. A delivered one says which run brought which
-- versions. It stays while a secret has its value from it, and for a time after that.
CREATE TABLE actions_imports(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL,
    repo_id BLOB NOT NULL,
    -- What the token of the run has to say: GitHub's number of the repository, a random audience and the branch.
    forge_repo_id INTEGER NOT NULL CHECK(forge_repo_id > 0),
    audience TEXT NOT NULL UNIQUE CHECK(length(audience) BETWEEN 32 AND 128),
    branch TEXT NOT NULL CHECK(length(branch) BETWEEN 1 AND 64),
    -- The commit that has the workflow, told by who opened the import. Until then no run is accepted.
    commit_sha TEXT CHECK(commit_sha IS NULL OR length(commit_sha) = 40),
    -- JSON: the names that were asked for.
    names TEXT NOT NULL DEFAULT '[]' CHECK(length(names) <= 16384),
    environment TEXT CHECK(environment IS NULL OR length(environment) BETWEEN 1 AND 255),
    runner TEXT CHECK(runner IS NULL OR length(runner) BETWEEN 1 AND 256),
    replaces INTEGER NOT NULL CHECK(replaces IN (0, 1)),
    binds INTEGER NOT NULL CHECK(binds IN (0, 1)),
    opened_by BLOB NOT NULL REFERENCES users(id),
    opened_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > opened_ms),
    closed_ms INTEGER,
    delivered_ms INTEGER,
    -- GitHub's number of the run and its attempt.
    forge_run_id INTEGER CHECK(forge_run_id > 0),
    forge_run_attempt INTEGER CHECK(forge_run_attempt > 0),
    -- JSON: what became of each name.
    outcome TEXT CHECK(outcome IS NULL OR length(outcome) <= 65536),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id),
    CHECK(closed_ms IS NULL OR delivered_ms IS NULL),
    CHECK((delivered_ms IS NULL) = (outcome IS NULL)),
    CHECK((delivered_ms IS NULL) = (forge_run_id IS NULL)),
    CHECK((delivered_ms IS NULL) = (forge_run_attempt IS NULL))
) WITHOUT ROWID;
CREATE UNIQUE INDEX actions_imports_open ON actions_imports(repo_id) WHERE delivered_ms IS NULL;
CREATE INDEX actions_imports_delivered ON actions_imports(repo_id, delivered_ms) WHERE delivered_ms IS NOT NULL;
CREATE INDEX actions_imports_old ON actions_imports(delivered_ms) WHERE delivered_ms IS NOT NULL;
CREATE TRIGGER actions_import_delivered_once BEFORE UPDATE ON actions_imports WHEN OLD.delivered_ms IS NOT NULL BEGIN
    SELECT RAISE(ABORT, 'a delivered import is a record');
END;

-- The import that brought a version; NULL for one that somebody wrote.
ALTER TABLE secret_versions ADD COLUMN import_id BLOB REFERENCES actions_imports(id) ON DELETE SET NULL;
CREATE INDEX secret_versions_by_import ON secret_versions(import_id) WHERE import_id IS NOT NULL;
CREATE TRIGGER secret_version_import BEFORE UPDATE OF import_id ON secret_versions
WHEN NEW.import_id IS NOT NULL OR EXISTS(SELECT 1 FROM actions_imports WHERE id = OLD.import_id) BEGIN
    SELECT RAISE(ABORT, 'secret version is immutable');
END;
CREATE TRIGGER actions_import_retained BEFORE DELETE ON actions_imports WHEN EXISTS(
    SELECT 1 FROM secret_versions v JOIN secrets s ON s.id = v.secret_id AND s.current_version = v.version
    WHERE v.import_id = OLD.id) BEGIN
    SELECT RAISE(ABORT, 'a secret has its value from this import');
END;

-- The record of who did what learns three more actions (6 opened an import, 7 ended one, 8 a run delivered), the run of
-- GitHub as a way, and what an action was about beyond its target, as JSON.
CREATE TABLE operation_audit_new(
    -- Counted per organization: a number they all shared would tell each how much the others do.
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    seq INTEGER NOT NULL CHECK(seq > 0),
    at_ms INTEGER NOT NULL,
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 8),
    target BLOB NOT NULL CHECK(length(target) = 16),
    actor_user_id BLOB CHECK(actor_user_id IS NULL OR length(actor_user_id) = 16),
    via INTEGER NOT NULL CHECK(via BETWEEN 0 AND 4),
    grant_id BLOB CHECK(grant_id IS NULL OR length(grant_id) = 16),
    client_id TEXT CHECK(client_id IS NULL OR length(client_id) BETWEEN 1 AND 64),
    details TEXT CHECK(details IS NULL OR length(details) <= 32768),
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
