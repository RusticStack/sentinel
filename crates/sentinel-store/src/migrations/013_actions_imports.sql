-- Imports of a repository's secrets from GitHub Actions. An open one waits for the one workflow run of that repository that
-- may bring them; its row goes when the next one of the repository is opened. A delivered one stays: it says which run
-- brought which versions.
CREATE TABLE actions_imports(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL,
    repo_id BLOB NOT NULL,
    -- What the token of the run has to say: GitHub's number of the repository, a random audience and the branch.
    forge_repo_id INTEGER NOT NULL CHECK(forge_repo_id > 0),
    audience TEXT NOT NULL UNIQUE CHECK(length(audience) BETWEEN 32 AND 128),
    branch TEXT NOT NULL CHECK(length(branch) BETWEEN 1 AND 64),
    -- JSON: the names that were asked for; NULL for all that come.
    names TEXT CHECK(names IS NULL OR length(names) <= 16384),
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
CREATE TRIGGER actions_import_delivered_once BEFORE UPDATE ON actions_imports WHEN OLD.delivered_ms IS NOT NULL BEGIN
    SELECT RAISE(ABORT, 'a delivered import is a record');
END;
CREATE TRIGGER actions_import_retained BEFORE DELETE ON actions_imports WHEN OLD.delivered_ms IS NOT NULL BEGIN
    SELECT RAISE(ABORT, 'a delivered import is a record');
END;

-- The import that brought a version; NULL for one that somebody wrote.
ALTER TABLE secret_versions ADD COLUMN import_id BLOB REFERENCES actions_imports(id);
CREATE TRIGGER secret_version_import BEFORE UPDATE OF import_id ON secret_versions BEGIN
    SELECT RAISE(ABORT, 'secret version is immutable');
END;
