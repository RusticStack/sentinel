-- Repositories added and kept in step from the interface.

-- Every repository of the installation, present and future, is added.
ALTER TABLE installations ADD COLUMN follow INTEGER NOT NULL DEFAULT 0 CHECK(follow IN (0, 1));

-- 1: GitHub withdrew the access, so the binding returns when GitHub shows the repository again. A binding a person
-- removed has 0 and stays removed.
ALTER TABLE source_bindings ADD COLUMN lost INTEGER NOT NULL DEFAULT 0 CHECK(lost IN (0, 1));
-- The remotes the repository had before it was renamed on GitHub, newest first, as a JSON array: a run recorded
-- with one of them is still a run of this repository.
ALTER TABLE source_bindings ADD COLUMN former TEXT NOT NULL DEFAULT '[]' CHECK(length(former) <= 4096);
-- A GitHub repository has no credential of its own to seal.
UPDATE source_bindings SET credential = x'' WHERE installation_id IS NOT NULL;
-- Only a live binding claims its GitHub repository, so an installation another tenant binds later can be used there.
DROP INDEX source_forge_repo;
CREATE UNIQUE INDEX source_forge_repo ON source_bindings(installation_id, forge_repo_id)
    WHERE installation_id IS NOT NULL AND revoked = 0;
CREATE INDEX source_bindings_by_forge ON source_bindings(tenant_id, forge_repo_id)
    WHERE forge_repo_id IS NOT NULL;

-- One refresh of the installation covers its repositories.
DELETE FROM github_refresh WHERE kind = 1;

-- Git servers a platform administrator allowed, beside those the deployment's file names.
CREATE TABLE source_destinations(
    destination TEXT PRIMARY KEY NOT NULL CHECK(length(destination) BETWEEN 9 AND 300),
    added_by BLOB REFERENCES users(id),
    added_ms INTEGER NOT NULL
) WITHOUT ROWID;

-- Why the delivery, or a pipeline it matched, did not run, in words for its author.
ALTER TABLE webhook_deliveries ADD COLUMN detail TEXT CHECK(detail IS NULL OR length(detail) BETWEEN 1 AND 1024);
