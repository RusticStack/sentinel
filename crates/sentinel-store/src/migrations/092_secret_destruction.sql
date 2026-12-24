-- Destroyed secret values, reusable secret names, refresh-token families, and the indexes the identity
-- purges and lookups need.

-- A revoked version keeps its row, for the audit trail and the version counter, but not its value: the
-- ciphertext is overwritten in the statement that revokes it. The marker below is the shortest value the
-- column's check admits; it names key 0, which no key file holds, and opens under no key.
DROP TRIGGER secret_version_reseal;
DROP TRIGGER secret_version_revoke;
PRAGMA secure_delete = ON;
UPDATE secret_versions SET sealed = x'02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000' WHERE revoked = 1;
PRAGMA secure_delete = OFF;
CREATE TRIGGER secret_version_revoke BEFORE UPDATE OF revoked ON secret_versions BEGIN
    SELECT RAISE(ABORT, 'secret revocation is final') WHERE NEW.revoked < OLD.revoked;
    SELECT RAISE(ABORT, 'revocation destroys the secret value') WHERE NEW.revoked = 1 AND
        NEW.sealed != x'02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000';
END;
-- A live version is only resealed forward, to a strictly newer key.
CREATE TRIGGER secret_version_reseal BEFORE UPDATE OF sealed ON secret_versions
WHEN NEW.revoked = 0 AND NOT (substr(OLD.sealed,1,1)=x'02' AND substr(NEW.sealed,1,1)=x'02'
          AND substr(NEW.sealed,2,4) > substr(OLD.sealed,2,4)) BEGIN
    SELECT RAISE(ABORT, 'secret version is immutable');
END;
CREATE TRIGGER secret_version_destroyed BEFORE UPDATE OF sealed ON secret_versions
WHEN NEW.revoked = 1 AND NEW.sealed != x'02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000' BEGIN
    SELECT RAISE(ABORT, 'secret version is destroyed');
END;

-- A deleted name can be set again, but only by moving its version on: the version is part of what a
-- ciphertext is sealed to, so a repeated one would let an old value pass as the new one.
DROP TRIGGER secrets_version_forward;
CREATE TRIGGER secrets_version_forward BEFORE UPDATE OF current_version, active ON secrets
WHEN NEW.current_version < OLD.current_version
    OR (NEW.active > OLD.active AND NEW.current_version = OLD.current_version) BEGIN
    SELECT RAISE(ABORT, 'secret versions only move forward');
END;

-- Every refresh token of a grant begins with the same random half, whose digest is kept here for the
-- grant's life. A rotated token's own row is purged after a day; this still tells it from an unknown one.
ALTER TABLE oauth_grants ADD COLUMN refresh_family BLOB
    CHECK(refresh_family IS NULL OR length(refresh_family) = 32);
CREATE UNIQUE INDEX oauth_grants_by_family ON oauth_grants(refresh_family)
    WHERE refresh_family IS NOT NULL;
CREATE TRIGGER oauth_grant_family BEFORE UPDATE OF refresh_family ON oauth_grants
WHEN OLD.refresh_family IS NOT NULL AND NEW.refresh_family IS NOT OLD.refresh_family BEGIN
    SELECT RAISE(ABORT, 'a refresh family is written once');
END;

-- The idle deadline never passes the absolute one (a trigger holds that), so expiry is one range.
DROP INDEX sessions_by_deadline;
CREATE INDEX sessions_by_idle_deadline ON sessions(idle_deadline_ms);
CREATE INDEX sessions_revoked ON sessions(revoked_ms) WHERE revoked_ms IS NOT NULL;
CREATE INDEX tokens_revoked ON api_tokens(revoked_ms) WHERE revoked_ms IS NOT NULL;
CREATE INDEX sign_in_states_consumed ON sign_in_states(consumed_ms) WHERE consumed_ms IS NOT NULL;

-- A provider account that signs in without a link is looked up among the invitations that name it.
CREATE INDEX invitations_by_identity ON invitations(provider, subject) WHERE provider IS NOT NULL;
