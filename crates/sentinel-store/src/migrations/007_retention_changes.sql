-- A shorter time that somebody set, which holds from starts_ms on. Until then nothing is deleted and it can be called off.
CREATE TABLE retention_changes(
    -- Both empty: the platform's own time. Only the repository empty: an organization's.
    tenant_id BLOB NOT NULL,
    repo_id BLOB NOT NULL,
    -- 1 logs, 2 artifacts.
    kind INTEGER NOT NULL CHECK(kind IN (1, 2)),
    -- NULL: what the level above has.
    retention_ms INTEGER CHECK(retention_ms IS NULL OR retention_ms > 0),
    created_ms INTEGER NOT NULL,
    starts_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, repo_id, kind)
) WITHOUT ROWID;
