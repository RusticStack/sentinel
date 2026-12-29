-- What somebody asked to have deleted before its time: the logs or the artifacts of an organization, or of one repository,
-- of runs that ended before a date. Nothing goes before starts_ms, until when it can be called off.
CREATE TABLE storage_cleanups(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    repo_id BLOB REFERENCES repos(id),
    -- 1 logs, 2 artifacts.
    kind INTEGER NOT NULL CHECK(kind IN (1, 2)),
    before_ms INTEGER NOT NULL,
    -- NULL from the command line of the controller's machine. platform: by the authority over the deployment.
    user_id BLOB REFERENCES users(id),
    platform INTEGER NOT NULL CHECK(platform IN (0, 1)),
    created_ms INTEGER NOT NULL,
    starts_ms INTEGER NOT NULL,
    -- 0 waits or runs, 1 done, 2 called off.
    state INTEGER NOT NULL DEFAULT 0 CHECK(state IN (0, 1, 2)),
    items INTEGER NOT NULL DEFAULT 0,
    bytes INTEGER NOT NULL DEFAULT 0,
    ended_ms INTEGER
) WITHOUT ROWID;
CREATE INDEX storage_cleanups_open ON storage_cleanups(starts_ms, tenant_id) WHERE state = 0;
CREATE INDEX storage_cleanups_by_tenant ON storage_cleanups(tenant_id, created_ms);

-- The request that deleted the log. NULL beside log_expired_ms: its time was over. It has no CHECK, for which an upgrade
-- would have to read every attempt.
ALTER TABLE attempts ADD COLUMN log_cleanup BLOB;
