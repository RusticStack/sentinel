-- The metadata database of a controller.
--
-- Times are Unix milliseconds. Identifiers are 16-byte UUIDs. The triggers hold what no statement may break whoever
-- wrote it: rows of one tenant never name another's, terms are written once, audit rows stay.

-- ====================
-- Accounts and sign-in
-- ====================

-- kind 0 is a person, 1 a service account confined to one tenant. status is the admission decision: 0 pending, 1
-- approved, 2 rejected; `active` is the one liveness predicate every authorization joins on.
CREATE TABLE users(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 1 AND 128),
    kind INTEGER NOT NULL DEFAULT 0 CHECK(kind IN (0, 1)),
    service_tenant_id BLOB REFERENCES tenants(id),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
    super_admin INTEGER NOT NULL DEFAULT 0 CHECK(super_admin IN (0, 1)),
    created_ms INTEGER NOT NULL,
    status INTEGER NOT NULL DEFAULT 1 CHECK(status IN (0, 1, 2)),
    email TEXT,
    email_verified_ms INTEGER,
    auto_join_gen INTEGER NOT NULL DEFAULT 0,
    -- The last day, in days since 1970 in UTC, on which a browser session of the account began or was extended.
    CHECK((kind = 0 AND service_tenant_id IS NULL) OR (kind = 1 AND service_tenant_id IS NOT NULL AND super_admin = 0))
) WITHOUT ROWID;
CREATE UNIQUE INDEX users_verified_email ON users(email) WHERE email_verified_ms IS NOT NULL;
CREATE INDEX users_by_email ON users(email) WHERE email IS NOT NULL;
CREATE TRIGGER user_identity_update BEFORE UPDATE OF kind, service_tenant_id ON users BEGIN
    SELECT RAISE(ABORT, 'principal kind is immutable') WHERE
        NEW.kind != OLD.kind OR NEW.service_tenant_id IS NOT OLD.service_tenant_id;
END;
-- The deployment always keeps one reachable super admin, whatever statement runs.
CREATE TRIGGER last_super_admin_update BEFORE UPDATE OF super_admin, active ON users
WHEN OLD.kind = 0 AND OLD.super_admin = 1 AND OLD.active = 1
AND (NEW.super_admin = 0 OR NEW.active = 0) BEGIN
    SELECT RAISE(ABORT, 'the last active super admin cannot be removed') WHERE NOT EXISTS(
        SELECT 1 FROM users WHERE id != OLD.id AND kind = 0 AND super_admin = 1 AND active = 1);
END;
CREATE TRIGGER last_super_admin_delete BEFORE DELETE ON users
WHEN OLD.kind = 0 AND OLD.super_admin = 1 AND OLD.active = 1 BEGIN
    SELECT RAISE(ABORT, 'the last active super admin cannot be removed') WHERE NOT EXISTS(
        SELECT 1 FROM users WHERE id != OLD.id AND kind = 0 AND super_admin = 1 AND active = 1);
END;
CREATE TRIGGER user_status_insert BEFORE INSERT ON users
WHEN NEW.active = 1 AND NEW.status != 1 BEGIN
    SELECT RAISE(ABORT, 'only an approved account can be active');
END;
CREATE TRIGGER user_status_update BEFORE UPDATE OF active, status ON users
WHEN NEW.active = 1 AND NEW.status != 1 BEGIN
    SELECT RAISE(ABORT, 'only an approved account can be active');
END;
CREATE TRIGGER user_email_insert BEFORE INSERT ON users
WHEN NEW.email IS NOT NULL OR NEW.email_verified_ms IS NOT NULL BEGIN
    SELECT RAISE(ABORT, 'invalid email') WHERE
        NEW.kind != 0 OR NEW.email IS NULL OR length(NEW.email) NOT BETWEEN 3 AND 254
        OR NEW.email != lower(NEW.email) OR instr(NEW.email, '@') < 2
        OR NEW.email GLOB '*[^ -~]*' OR NEW.email GLOB '* *';
END;
CREATE TRIGGER user_email_update BEFORE UPDATE OF email, email_verified_ms ON users
WHEN NEW.email IS NOT NULL OR NEW.email_verified_ms IS NOT NULL BEGIN
    SELECT RAISE(ABORT, 'invalid email') WHERE
        NEW.kind != 0 OR NEW.email IS NULL OR length(NEW.email) NOT BETWEEN 3 AND 254
        OR NEW.email != lower(NEW.email) OR instr(NEW.email, '@') < 2
        OR NEW.email GLOB '*[^ -~]*' OR NEW.email GLOB '* *';
END;

-- tenant_id is the organization whose own App proved the identity, NULL for the shared App. Whoever owns an App controls
-- where GitHub sends its sign-ins, so its proof counts in its own organization and nowhere else.
CREATE TABLE external_identities(
    provider TEXT NOT NULL CHECK(length(provider) BETWEEN 1 AND 64),
    subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 255),
    user_id BLOB NOT NULL REFERENCES users(id),
    tenant_id BLOB REFERENCES tenants(id),
    created_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX identities_by_subject ON external_identities(provider, subject, COALESCE(tenant_id, x''));
CREATE INDEX identities_by_user ON external_identities(user_id);
CREATE TRIGGER identity_insert BEFORE INSERT ON external_identities BEGIN
    SELECT RAISE(ABORT, 'external identity requires human user') WHERE NOT EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 0);
END;
CREATE TRIGGER identity_update BEFORE UPDATE ON external_identities BEGIN
    SELECT RAISE(ABORT, 'external identity link is immutable');
END;

-- A pending account may hold the credential it registered with; using it still needs an active account.
CREATE TABLE local_credentials(
    user_id BLOB PRIMARY KEY NOT NULL REFERENCES users(id),
    username TEXT NOT NULL UNIQUE CHECK(length(username) BETWEEN 1 AND 63),
    phc TEXT NOT NULL CHECK(length(phc) BETWEEN 16 AND 512),
    updated_ms INTEGER NOT NULL,
    failures INTEGER NOT NULL DEFAULT 0 CHECK(failures >= 0),
    locked_until_ms INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TRIGGER credential_update BEFORE UPDATE ON local_credentials BEGIN
    SELECT RAISE(ABORT, 'login identity is immutable') WHERE
        NEW.username != OLD.username OR NEW.user_id != OLD.user_id;
END;
CREATE TRIGGER credential_insert BEFORE INSERT ON local_credentials BEGIN
    SELECT RAISE(ABORT, 'local credentials require a human account') WHERE NOT EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 0 AND status != 2);
    SELECT RAISE(ABORT, 'invalid username') WHERE
        NEW.username GLOB '*[^a-z0-9._-]*' OR substr(NEW.username, 1, 1) GLOB '[^a-z0-9]';
END;

-- last_step is what makes a code work once (RFC 6238 leaves that to the server). failures and locked_until_ms count
-- wrong proofs per account, across every session.
CREATE TABLE mfa_totp(
    user_id BLOB PRIMARY KEY NOT NULL REFERENCES users(id),
    sealed_seed BLOB NOT NULL CHECK(length(sealed_seed) BETWEEN 25 AND 256),
    created_ms INTEGER NOT NULL,
    confirmed_ms INTEGER,
    last_step INTEGER,
    failures INTEGER NOT NULL DEFAULT 0 CHECK(failures >= 0),
    locked_until_ms INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TRIGGER totp_insert BEFORE INSERT ON mfa_totp BEGIN
    SELECT RAISE(ABORT, 'a second factor requires an active human account') WHERE NOT EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 0 AND active = 1);
END;
CREATE TRIGGER totp_update BEFORE UPDATE ON mfa_totp BEGIN
    SELECT RAISE(ABORT, 'second factor identity is immutable') WHERE
        NEW.user_id != OLD.user_id OR NEW.created_ms != OLD.created_ms OR
        (OLD.confirmed_ms IS NOT NULL AND (NEW.confirmed_ms IS NULL OR
            (NEW.sealed_seed != OLD.sealed_seed AND NOT (
                substr(NEW.sealed_seed, 1, 1) = x'01'
                AND substr(NEW.sealed_seed, 2, 4) > substr(OLD.sealed_seed, 2, 4)))));
    SELECT RAISE(ABORT, 'a time step is accepted once') WHERE
        OLD.last_step IS NOT NULL AND NEW.last_step IS NOT NULL
        AND NEW.last_step < OLD.last_step;
END;

CREATE TABLE mfa_recovery_codes(
    code_digest BLOB PRIMARY KEY NOT NULL CHECK(length(code_digest) = 32),
    user_id BLOB NOT NULL REFERENCES users(id),
    created_ms INTEGER NOT NULL,
    used_ms INTEGER
) WITHOUT ROWID;
CREATE INDEX recovery_codes_by_user ON mfa_recovery_codes(user_id) WHERE used_ms IS NULL;
CREATE TRIGGER recovery_code_update BEFORE UPDATE ON mfa_recovery_codes BEGIN
    SELECT RAISE(ABORT, 'a recovery code is spent once') WHERE
        NEW.code_digest != OLD.code_digest OR NEW.user_id != OLD.user_id OR
        OLD.used_ms IS NOT NULL;
END;

-- Every credential in this database is stored as the BLAKE3 digest of its secret: checking one is a primary-key probe,
-- and a stolen copy yields nothing to present. `id` is the handle a session is listed and revoked by.
CREATE TABLE sessions(
    token_digest BLOB PRIMARY KEY NOT NULL CHECK(length(token_digest) = 32),
    user_id BLOB NOT NULL REFERENCES users(id),
    csrf_digest BLOB NOT NULL CHECK(length(csrf_digest) = 32),
    created_ms INTEGER NOT NULL,
    idle_deadline_ms INTEGER NOT NULL,
    absolute_deadline_ms INTEGER NOT NULL,
    revoked_ms INTEGER,
    id BLOB NOT NULL CHECK(length(id) = 16),
    stepped_up_ms INTEGER,
    step_up_failures INTEGER NOT NULL DEFAULT 0 CHECK(step_up_failures >= 0),
    -- When it was last extended, which is at most a few minutes behind its last use, and from where.
    seen_ms INTEGER NOT NULL,
    address TEXT CHECK(length(address) <= 45),
    agent TEXT CHECK(length(agent) BETWEEN 1 AND 64),
    -- The one organization a session reaches that was opened through that organization's own GitHub App.
    tenant_id BLOB REFERENCES tenants(id)
) WITHOUT ROWID;
CREATE INDEX sessions_by_user ON sessions(user_id) WHERE revoked_ms IS NULL;
CREATE UNIQUE INDEX sessions_by_id ON sessions(id);
CREATE INDEX sessions_by_idle_deadline ON sessions(idle_deadline_ms);
CREATE INDEX sessions_revoked ON sessions(revoked_ms) WHERE revoked_ms IS NOT NULL;
CREATE TRIGGER session_insert BEFORE INSERT ON sessions BEGIN
    SELECT RAISE(ABORT, 'sessions require an active human user') WHERE NOT EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 0 AND active = 1);
    SELECT RAISE(ABORT, 'session deadlines must be ordered') WHERE
        NEW.idle_deadline_ms > NEW.absolute_deadline_ms OR NEW.created_ms > NEW.idle_deadline_ms;
END;
CREATE TRIGGER session_update BEFORE UPDATE ON sessions BEGIN
    SELECT RAISE(ABORT, 'session identity is immutable') WHERE
        NEW.token_digest != OLD.token_digest OR NEW.user_id != OLD.user_id OR
        NEW.csrf_digest != OLD.csrf_digest OR NEW.created_ms != OLD.created_ms OR
        NEW.absolute_deadline_ms != OLD.absolute_deadline_ms OR
        NEW.id != OLD.id OR NEW.tenant_id IS NOT OLD.tenant_id OR
        (OLD.revoked_ms IS NOT NULL AND NEW.revoked_ms IS NULL) OR
        NEW.idle_deadline_ms > NEW.absolute_deadline_ms;
    -- Step-up freshness only ever moves forward, and never onto a revoked
    -- session: an expired proof cannot be back-dated into validity.
    SELECT RAISE(ABORT, 'step-up cannot move backwards') WHERE
        NEW.stepped_up_ms IS NOT OLD.stepped_up_ms AND
        (OLD.stepped_up_ms IS NOT NULL AND NEW.stepped_up_ms <= OLD.stepped_up_ms
         OR NEW.stepped_up_ms IS NULL OR OLD.revoked_ms IS NOT NULL);
END;

-- One round trip to an external provider. redirect_to is a path on this site, never a URL.
CREATE TABLE sign_in_states(
    state_digest BLOB PRIMARY KEY NOT NULL CHECK(length(state_digest) = 32),
    provider TEXT NOT NULL CHECK(length(provider) BETWEEN 1 AND 64),
    redirect_to TEXT
        CHECK(redirect_to IS NULL OR (length(redirect_to) BETWEEN 1 AND 2048 AND substr(redirect_to, 1, 1) = '/' AND substr(redirect_to, 1, 2) != '//')),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    consumed_ms INTEGER,
    -- The App the person was sent to, the only one that may answer.
    app_id BLOB NOT NULL CHECK(length(app_id) = 16)
) WITHOUT ROWID;
CREATE INDEX sign_in_states_by_expiry ON sign_in_states(expires_ms);
CREATE INDEX sign_in_states_consumed ON sign_in_states(consumed_ms) WHERE consumed_ms IS NOT NULL;
CREATE TRIGGER sign_in_state_update BEFORE UPDATE ON sign_in_states BEGIN
    SELECT RAISE(ABORT, 'sign-in state is single use') WHERE
        NEW.state_digest != OLD.state_digest OR NEW.provider != OLD.provider OR
        NEW.app_id != OLD.app_id OR
        NEW.redirect_to IS NOT OLD.redirect_to OR NEW.created_ms != OLD.created_ms OR
        NEW.expires_ms != OLD.expires_ms OR OLD.consumed_ms IS NOT NULL;
END;

CREATE TABLE email_verifications(
    token_digest BLOB PRIMARY KEY NOT NULL CHECK(length(token_digest) = 32),
    user_id BLOB NOT NULL REFERENCES users(id),
    email TEXT NOT NULL CHECK(length(email) BETWEEN 3 AND 254),
    -- Deliberately not a foreign key: spent and expired invitations are purged on their own schedule, and a token
    -- that outlives its invitation simply redeems nothing.
    invitation BLOB CHECK(invitation IS NULL OR length(invitation) = 16),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    used_ms INTEGER
) WITHOUT ROWID;
CREATE INDEX email_verifications_by_user ON email_verifications(user_id, created_ms);
CREATE INDEX email_verifications_by_expiry ON email_verifications(expires_ms);
CREATE TRIGGER email_verification_update BEFORE UPDATE ON email_verifications BEGIN
    SELECT RAISE(ABORT, 'verification terms are immutable') WHERE
        NEW.token_digest != OLD.token_digest OR NEW.user_id != OLD.user_id OR
        NEW.email != OLD.email OR NEW.invitation IS NOT OLD.invitation OR
        NEW.created_ms != OLD.created_ms OR NEW.expires_ms != OLD.expires_ms OR
        (OLD.used_ms IS NOT NULL AND NEW.used_ms IS NOT OLD.used_ms);
END;

CREATE TABLE setup_token(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    failures INTEGER NOT NULL DEFAULT 0 CHECK(failures >= 0),
    locked_until_ms INTEGER NOT NULL DEFAULT 0
);

-- Its one row is what ends first-admin setup, for good.
CREATE TABLE bootstrap(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    completed_ms INTEGER NOT NULL,
    user_id BLOB NOT NULL REFERENCES users(id)
);
CREATE TRIGGER bootstrap_once BEFORE UPDATE ON bootstrap BEGIN
    SELECT RAISE(ABORT, 'bootstrap is already complete');
END;
CREATE TRIGGER bootstrap_undeletable BEFORE DELETE ON bootstrap BEGIN
    SELECT RAISE(ABORT, 'bootstrap is already complete');
END;

CREATE TABLE auth_audit(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL,
    event INTEGER NOT NULL,
    actor_user_id BLOB REFERENCES users(id),
    subject_user_id BLOB REFERENCES users(id),
    host_local INTEGER NOT NULL CHECK(host_local IN (0, 1)),
    detail TEXT CHECK(detail IS NULL OR length(detail) <= 128),
    -- What an event that concerns no account is about: 0 an organization, 1 a pool, 2 a worker.
    about_kind INTEGER CHECK(about_kind IN (0, 1, 2)),
    about_id BLOB CHECK(length(about_id) = 16),
    CHECK((about_kind IS NULL) = (about_id IS NULL)),
    CHECK(about_id IS NULL OR subject_user_id IS NULL)
);
CREATE INDEX audit_by_time ON auth_audit(at_ms);
CREATE TRIGGER audit_immutable BEFORE UPDATE ON auth_audit BEGIN
    SELECT RAISE(ABORT, 'audit records are append-only');
END;
CREATE TRIGGER audit_undeletable BEFORE DELETE ON auth_audit BEGIN
    SELECT RAISE(ABORT, 'audit records are append-only');
END;

-- How many events auth_audit had no room for, because strangers cause them at will.
CREATE TABLE audit_dropped(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    events INTEGER NOT NULL CHECK(events >= 0)
);
INSERT INTO audit_dropped(id, events) VALUES (1, 0);

-- ==========================================
-- Tenants, repositories and who may use them
-- ==========================================
-- 
-- Accounts are global: access to tenant data is always decided through a live membership, never by the tenant
-- column alone.

-- kind 0 is an organization, 1 a personal namespace. authz_epoch moves whenever who may act in the tenant changes: a
-- long-lived stream compares it instead of running its predicate again for every frame. membership_source 1 derives the
-- members from GitHub.
CREATE TABLE tenants(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    slug TEXT NOT NULL UNIQUE,
    created_ms INTEGER NOT NULL,
    kind INTEGER NOT NULL DEFAULT 0 CHECK(kind IN (0, 1)),
    owner_user_id BLOB REFERENCES users(id),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
    authz_epoch INTEGER NOT NULL DEFAULT 0 CHECK(authz_epoch >= 0),
    membership_source INTEGER NOT NULL DEFAULT 0 CHECK(membership_source IN (0, 1)),
    runner_mode INTEGER NOT NULL DEFAULT 0 CHECK(runner_mode IN (0, 1))
) WITHOUT ROWID;
CREATE UNIQUE INDEX personal_namespace_owner ON tenants(owner_user_id) WHERE kind = 1;
CREATE INDEX tenants_github_backed ON tenants(id) WHERE membership_source = 1;
CREATE TRIGGER namespace_insert BEFORE INSERT ON tenants BEGIN
    SELECT RAISE(ABORT, 'invalid namespace') WHERE
        length(NEW.slug) NOT BETWEEN 1 AND 63 OR NEW.slug GLOB '*[^a-z0-9-]*' OR
        substr(NEW.slug, 1, 1) = '-' OR substr(NEW.slug, -1, 1) = '-' OR
        (NEW.kind = 0 AND NEW.owner_user_id IS NOT NULL) OR
        (NEW.kind = 1 AND NOT EXISTS(SELECT 1 FROM users WHERE id = NEW.owner_user_id AND kind = 0 AND active = 1));
END;
CREATE TRIGGER namespace_update BEFORE UPDATE OF slug, kind, owner_user_id ON tenants BEGIN
    SELECT RAISE(ABORT, 'namespace identity is immutable') WHERE
        NEW.slug != OLD.slug OR NEW.kind != OLD.kind OR NEW.owner_user_id IS NOT OLD.owner_user_id;
END;
CREATE TRIGGER tenant_epoch_monotonic BEFORE UPDATE OF authz_epoch ON tenants
WHEN NEW.authz_epoch < OLD.authz_epoch BEGIN
    SELECT RAISE(ABORT, 'authorization epoch only moves forward');
END;
CREATE TRIGGER tenant_backing_update BEFORE UPDATE OF membership_source ON tenants
WHEN NEW.membership_source = 1 AND NEW.kind != 0 BEGIN
    SELECT RAISE(ABORT, 'only an organization can be github-backed');
END;

CREATE TABLE memberships(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    user_id BLOB NOT NULL REFERENCES users(id),
    role INTEGER NOT NULL CHECK(role IN (1, 2, 3)),
    synced_ms INTEGER,
    -- The last day (UTC, counted from 1970) the member looked at this organization. A day for the whole account would
    -- tell its administrators of visits to others.
    last_here_day INTEGER,
    PRIMARY KEY(tenant_id, user_id)
) WITHOUT ROWID;
CREATE INDEX memberships_by_user ON memberships(user_id, tenant_id);
CREATE TRIGGER membership_insert BEFORE INSERT ON memberships BEGIN
    SELECT RAISE(ABORT, 'invalid service membership') WHERE EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 1
        AND (service_tenant_id != NEW.tenant_id OR NEW.role = 3));
END;
CREATE TRIGGER membership_update BEFORE UPDATE ON memberships BEGIN
    SELECT RAISE(ABORT, 'invalid service membership') WHERE EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 1
        AND (service_tenant_id != NEW.tenant_id OR NEW.role = 3));
    SELECT RAISE(ABORT, 'personal owner membership is required') WHERE OLD.role = 3
        AND EXISTS(SELECT 1 FROM tenants WHERE id = OLD.tenant_id AND owner_user_id = OLD.user_id)
        AND (NEW.role != 3 OR NEW.tenant_id != OLD.tenant_id OR NEW.user_id != OLD.user_id);
END;
CREATE TRIGGER membership_delete BEFORE DELETE ON memberships BEGIN
    SELECT RAISE(ABORT, 'personal owner membership is required') WHERE EXISTS(
        SELECT 1 FROM tenants WHERE id = OLD.tenant_id AND owner_user_id = OLD.user_id);
END;
CREATE TRIGGER membership_derived_insert BEFORE INSERT ON memberships
WHEN NEW.synced_ms IS NOT NULL BEGIN
    SELECT RAISE(ABORT, 'derived membership needs a github-backed tenant') WHERE NOT EXISTS(
        SELECT 1 FROM tenants WHERE id = NEW.tenant_id AND membership_source = 1
        AND kind = 0);
END;
CREATE TRIGGER membership_derived_update BEFORE UPDATE OF synced_ms ON memberships
WHEN NEW.synced_ms IS NOT NULL AND NEW.synced_ms IS NOT OLD.synced_ms BEGIN
    SELECT RAISE(ABORT, 'derived membership needs a github-backed tenant') WHERE NOT EXISTS(
        SELECT 1 FROM tenants WHERE id = NEW.tenant_id AND membership_source = 1
        AND kind = 0);
END;

-- Someone removed on purpose stays out: domain auto-join does not add them again.
CREATE TABLE membership_removals(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    user_id BLOB NOT NULL REFERENCES users(id),
    removed_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, user_id)
) WITHOUT ROWID;

CREATE TABLE repos(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    name TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    -- As the newest webhook named it; NULL for a repository no webhook has spoken of.
    default_branch TEXT CHECK(default_branch IS NULL OR length(default_branch) BETWEEN 1 AND 512),
    -- The ref patterns whose runs may have a GitHub token that writes, as a JSON array. NULL: the default branch and tags.
    write_refs TEXT CHECK(write_refs IS NULL OR length(write_refs) <= 40000),
    -- The number of its newest run. It never falls, so a number names one run even after old ones are gone.
    last_run INTEGER NOT NULL DEFAULT 0,
    UNIQUE(tenant_id, name)
) WITHOUT ROWID;
CREATE UNIQUE INDEX repos_ownership ON repos(tenant_id, id);
CREATE TRIGGER repo_owner_update BEFORE UPDATE OF tenant_id ON repos WHEN NEW.tenant_id != OLD.tenant_id BEGIN
    SELECT RAISE(ABORT, 'repository ownership is immutable');
END;

CREATE TABLE repo_grants(
    tenant_id BLOB NOT NULL,
    repo_id BLOB NOT NULL,
    user_id BLOB NOT NULL,
    permissions INTEGER NOT NULL CHECK(permissions BETWEEN 1 AND 39 AND permissions & 24 = 0),
    synced_ms INTEGER,
    PRIMARY KEY(tenant_id, user_id, repo_id),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id),
    FOREIGN KEY(tenant_id, user_id) REFERENCES memberships(tenant_id, user_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE invitations(
    token_digest BLOB PRIMARY KEY NOT NULL CHECK(length(token_digest) = 32),
    id BLOB NOT NULL UNIQUE CHECK(length(id) = 16),
    tenant_id BLOB REFERENCES tenants(id),
    role INTEGER CHECK(role IS NULL OR role IN (1, 2, 3)),
    provider TEXT CHECK(provider IS NULL OR length(provider) BETWEEN 1 AND 64),
    subject TEXT CHECK(subject IS NULL OR length(subject) BETWEEN 1 AND 255),
    created_by BLOB REFERENCES users(id),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    redeemed_ms INTEGER,
    redeemed_by BLOB REFERENCES users(id),
    revoked_ms INTEGER,
    email TEXT CHECK(email IS NULL OR length(email) BETWEEN 3 AND 254),
    -- A role without a tenant would grant membership of nothing; a bound subject without its provider is not an
    -- identity.
    CHECK((role IS NULL) = (tenant_id IS NULL)),
    CHECK((provider IS NULL) = (subject IS NULL)),
    CHECK((redeemed_ms IS NULL) = (redeemed_by IS NULL))
) WITHOUT ROWID;
CREATE INDEX invitations_by_tenant ON invitations(tenant_id, created_ms);
CREATE INDEX invitations_by_expiry ON invitations(expires_ms);
CREATE INDEX invitations_by_identity ON invitations(provider, subject) WHERE provider IS NOT NULL;
CREATE TRIGGER invitation_update BEFORE UPDATE ON invitations BEGIN
    SELECT RAISE(ABORT, 'invitation terms are immutable') WHERE
        NEW.token_digest != OLD.token_digest OR NEW.id != OLD.id OR
        NEW.tenant_id IS NOT OLD.tenant_id OR NEW.role IS NOT OLD.role OR
        NEW.provider IS NOT OLD.provider OR NEW.subject IS NOT OLD.subject OR
        NEW.email IS NOT OLD.email OR
        NEW.created_ms != OLD.created_ms OR NEW.expires_ms != OLD.expires_ms OR
        (OLD.redeemed_ms IS NOT NULL AND NEW.redeemed_ms IS NULL) OR
        (OLD.revoked_ms IS NOT NULL AND NEW.revoked_ms IS NULL);
END;

-- What the person is given with the membership. Without a repository: all there are when they join.
CREATE TABLE invitation_repos(
    invitation_id BLOB NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
    tenant_id BLOB NOT NULL,
    repo_id BLOB,
    permissions INTEGER NOT NULL CHECK(permissions BETWEEN 1 AND 39 AND permissions & 24 = 0),
    UNIQUE(invitation_id, repo_id),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX invitation_repos_by_repo ON invitation_repos(tenant_id, repo_id);
CREATE TRIGGER invitation_repo_update BEFORE UPDATE ON invitation_repos BEGIN
    SELECT RAISE(ABORT, 'invitation terms are immutable');
END;

-- permissions are the repository bits and the two administrative ones; tenant_id and repo_id narrow them.
CREATE TABLE api_tokens(
    token_digest BLOB PRIMARY KEY NOT NULL CHECK(length(token_digest) = 32),
    id BLOB NOT NULL UNIQUE CHECK(length(id) = 16),
    user_id BLOB NOT NULL REFERENCES users(id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
    -- Repository bits plus the two administrative bits; never zero, since a credential that can do nothing is a
    -- mistake, not a safe default.
    permissions INTEGER NOT NULL CHECK(permissions BETWEEN 1 AND 63),
    tenant_id BLOB REFERENCES tenants(id),
    repo_id BLOB REFERENCES repos(id),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    last_used_ms INTEGER,
    revoked_ms INTEGER
) WITHOUT ROWID;
CREATE INDEX tokens_by_user ON api_tokens(user_id, created_ms);
CREATE INDEX tokens_by_expiry ON api_tokens(expires_ms);
CREATE INDEX tokens_revoked ON api_tokens(revoked_ms) WHERE revoked_ms IS NOT NULL;
CREATE TRIGGER token_insert BEFORE INSERT ON api_tokens BEGIN
    SELECT RAISE(ABORT, 'credentials require an active account') WHERE NOT EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND active = 1);
    -- Platform administration cannot be delegated to an account that does not
    -- hold it, and a service principal can never carry it at all.
    SELECT RAISE(ABORT, 'platform scope requires a super admin') WHERE
        NEW.permissions & 16 != 0 AND NOT EXISTS(
            SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 0 AND super_admin = 1);
    -- A service principal's credential is confined to its own home tenant.
    SELECT RAISE(ABORT, 'service credentials are confined to their home tenant') WHERE EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 1
        AND (NEW.tenant_id IS NULL OR NEW.tenant_id != service_tenant_id));
    -- A repository scope must name a repository of the scoped tenant, so the
    -- narrowing filter cannot be made to point across an ownership boundary.
    SELECT RAISE(ABORT, 'repository scope requires its owning tenant') WHERE
        NEW.repo_id IS NOT NULL AND NOT EXISTS(
            SELECT 1 FROM repos WHERE id = NEW.repo_id AND tenant_id = NEW.tenant_id);
END;
CREATE TRIGGER token_update BEFORE UPDATE ON api_tokens BEGIN
    SELECT RAISE(ABORT, 'credential scope is immutable') WHERE
        NEW.token_digest != OLD.token_digest OR NEW.id != OLD.id OR
        NEW.user_id != OLD.user_id OR NEW.permissions != OLD.permissions OR
        NEW.tenant_id IS NOT OLD.tenant_id OR NEW.repo_id IS NOT OLD.repo_id OR
        NEW.created_ms != OLD.created_ms OR NEW.expires_ms != OLD.expires_ms OR
        (OLD.revoked_ms IS NOT NULL AND NEW.revoked_ms IS NULL);
END;

CREATE TABLE deployment_policy(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    registration INTEGER NOT NULL CHECK(registration IN (0, 1, 2)),
    installation_binding INTEGER NOT NULL CHECK(installation_binding IN (0, 1)),
    updated_ms INTEGER NOT NULL,
    updated_by BLOB REFERENCES users(id),
    oauth_client_registration INTEGER NOT NULL DEFAULT 1 CHECK(oauth_client_registration IN (0, 1, 2))
);
-- New accounts need an invitation, and a tenant's administrator may bind a GitHub installation to it.
INSERT INTO deployment_policy(id, registration, installation_binding, updated_ms) VALUES (1, 1, 1, 0);
CREATE TRIGGER policy_single_row BEFORE INSERT ON deployment_policy BEGIN
    SELECT RAISE(ABORT, 'deployment policy is a single row');
END;
CREATE TRIGGER policy_undeletable BEFORE DELETE ON deployment_policy BEGIN
    SELECT RAISE(ABORT, 'deployment policy is a single row');
END;

CREATE TABLE instance_settings(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
    base_url TEXT CHECK(base_url IS NULL OR length(base_url) BETWEEN 1 AND 255),
    updated_ms INTEGER NOT NULL
);

CREATE TABLE auto_join_domains(
    domain TEXT PRIMARY KEY NOT NULL CHECK(length(domain) BETWEEN 3 AND 253),
    slug TEXT NOT NULL CHECK(length(slug) BETWEEN 1 AND 63)
) WITHOUT ROWID;

-- Moves when the domains change, so accounts that were checked before are checked again (users.auto_join_gen).
CREATE TABLE auto_join_state(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    generation INTEGER NOT NULL CHECK(generation >= 1)
);
INSERT INTO auto_join_state(id, generation) VALUES (1, 1);

-- =====
-- OAuth
-- =====

-- resource says what its tokens are for: 1 the API, 2 the MCP server. registration_kind 0 is built in or created by an
-- administrator, 1 registered itself, 2 is a client metadata document.
CREATE TABLE oauth_clients(
    client_id TEXT PRIMARY KEY NOT NULL CHECK(length(client_id) BETWEEN 1 AND 64),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
    first_party INTEGER NOT NULL CHECK(first_party IN (0, 1)),
    loopback INTEGER NOT NULL CHECK(loopback IN (0, 1)),
    redirect_path TEXT CHECK(redirect_path IS NULL OR length(redirect_path) BETWEEN 1 AND 128),
    device INTEGER NOT NULL CHECK(device IN (0, 1)),
    max_scopes INTEGER NOT NULL CHECK(max_scopes BETWEEN 1 AND 4294967295),
    created_ms INTEGER NOT NULL,
    disabled_ms INTEGER,
    resource INTEGER NOT NULL DEFAULT 1 CHECK(resource IN (1, 2)),
    registration_kind INTEGER NOT NULL DEFAULT 0 CHECK(registration_kind IN (0, 1, 2)),
    metadata_url TEXT
        CHECK(metadata_url IS NULL OR (length(metadata_url) BETWEEN 1 AND 2048 AND registration_kind = 2)),
    registrant BLOB CHECK(registrant IS NULL OR length(registrant) = 16),
    CHECK(loopback = 0 OR redirect_path IS NOT NULL)
) WITHOUT ROWID;
INSERT INTO oauth_clients(client_id, name, first_party, loopback, redirect_path, device, max_scopes, created_ms)
    VALUES ('sentinel-cli', 'Sentinel CLI', 1, 1, '/callback', 1, 1023, 0);
CREATE UNIQUE INDEX oauth_client_metadata_url ON oauth_clients(metadata_url) WHERE metadata_url IS NOT NULL;
CREATE INDEX oauth_clients_by_registration ON oauth_clients(registration_kind, created_ms)
    WHERE registration_kind != 0;
CREATE INDEX oauth_clients_by_registrant ON oauth_clients(registrant) WHERE registrant IS NOT NULL;
CREATE TRIGGER oauth_mcp_client_policy BEFORE INSERT ON oauth_clients
WHEN NEW.registration_kind != 0 BEGIN
    SELECT RAISE(ABORT, 'invalid MCP OAuth client policy') WHERE
        NEW.resource != 2 OR NEW.first_party != 0 OR NEW.loopback != 0 OR
        NEW.redirect_path IS NOT NULL OR NEW.device != 0 OR
        (NEW.max_scopes & ~79) != 0 OR
        (NEW.registration_kind = 1 AND NEW.metadata_url IS NOT NULL) OR
        (NEW.registration_kind = 2 AND NEW.metadata_url IS NULL);
    SELECT RAISE(ABORT, 'MCP OAuth client capacity reached') WHERE
        (SELECT count(*) FROM oauth_clients
         WHERE registration_kind != 0 AND disabled_ms IS NULL) >= 512;
END;
CREATE TRIGGER oauth_mcp_client_policy_update BEFORE UPDATE ON oauth_clients
WHEN OLD.registration_kind != 0 BEGIN
    SELECT RAISE(ABORT, 'invalid MCP OAuth client policy') WHERE
        NEW.client_id != OLD.client_id OR NEW.resource != 2 OR
        NEW.first_party != 0 OR NEW.loopback != 0 OR
        NEW.redirect_path IS NOT NULL OR NEW.device != 0 OR
        NEW.registration_kind != OLD.registration_kind OR
        NEW.metadata_url IS NOT OLD.metadata_url OR
        (NEW.max_scopes & ~79) != 0;
END;

CREATE TABLE oauth_client_redirects(
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    uri TEXT NOT NULL CHECK(length(uri) BETWEEN 1 AND 512),
    PRIMARY KEY(client_id, uri)
) WITHOUT ROWID;

-- kind 1 is an authorization code, 2 a device, 3 a service account. created_session is the browser session that minted a
-- service grant, so revoking the session revokes what it made. revoked_reason: 1 revoked by its client, 2 refresh token
-- replayed, 3 code replayed, 4 account suspended or reset, 5 membership removed, 6 tenant suspended, 7 by an administrator.
CREATE TABLE oauth_grants(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    user_id BLOB NOT NULL REFERENCES users(id),
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    kind INTEGER NOT NULL CHECK(kind IN (1, 2, 3)),
    scopes INTEGER NOT NULL CHECK(scopes BETWEEN 1 AND 4294967295),
    tenant_id BLOB REFERENCES tenants(id),
    repo_id BLOB REFERENCES repos(id),
    name TEXT CHECK(name IS NULL OR length(name) BETWEEN 1 AND 128),
    created_by BLOB CHECK(created_by IS NULL OR length(created_by) = 16),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms AND expires_ms <= created_ms + 7776000000),
    last_used_ms INTEGER,
    revoked_ms INTEGER,
    revoked_reason INTEGER CHECK(revoked_reason IS NULL OR revoked_reason BETWEEN 1 AND 7),
    resource INTEGER NOT NULL DEFAULT 1 CHECK(resource IN (1, 2)),
    created_session BLOB CHECK(created_session IS NULL OR length(created_session) = 16),
    refresh_family BLOB CHECK(refresh_family IS NULL OR length(refresh_family) = 32),
    CHECK((revoked_ms IS NULL) = (revoked_reason IS NULL)),
    CHECK(repo_id IS NULL OR tenant_id IS NOT NULL)
) WITHOUT ROWID;
CREATE INDEX oauth_grants_by_user ON oauth_grants(user_id, created_ms);
CREATE INDEX oauth_grants_by_tenant ON oauth_grants(tenant_id) WHERE tenant_id IS NOT NULL;
CREATE INDEX oauth_grants_by_expiry ON oauth_grants(expires_ms);
CREATE INDEX oauth_grants_revoked ON oauth_grants(revoked_ms) WHERE revoked_ms IS NOT NULL;
CREATE INDEX oauth_grants_by_client ON oauth_grants(client_id);
CREATE INDEX oauth_grants_by_created_session ON oauth_grants(created_by, created_session)
    WHERE created_session IS NOT NULL;
CREATE INDEX oauth_grants_by_unattributed_minter ON oauth_grants(created_by, created_ms)
    WHERE kind = 3 AND created_session IS NULL AND revoked_ms IS NULL;
CREATE UNIQUE INDEX oauth_grants_by_family ON oauth_grants(refresh_family) WHERE refresh_family IS NOT NULL;
CREATE TRIGGER oauth_grant_insert BEFORE INSERT ON oauth_grants BEGIN
    SELECT RAISE(ABORT, 'grants require an active account') WHERE NOT EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND active = 1);
    SELECT RAISE(ABORT, 'grants are issued live') WHERE
        NEW.revoked_ms IS NOT NULL OR NEW.last_used_ms IS NOT NULL;
    -- platform:admin (512) only for an actual super admin; tenant:admin (256)
    -- never for a service principal.
    SELECT RAISE(ABORT, 'platform scope requires a super admin') WHERE
        NEW.scopes & 512 != 0 AND NOT EXISTS(
            SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 0 AND super_admin = 1);
    SELECT RAISE(ABORT, 'service principals cannot administer tenants') WHERE
        NEW.scopes & 256 != 0 AND EXISTS(SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 1);
    SELECT RAISE(ABORT, 'service grants are confined to their home tenant') WHERE EXISTS(
        SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 1
        AND (NEW.tenant_id IS NULL OR NEW.tenant_id != service_tenant_id));
    SELECT RAISE(ABORT, 'repository scope requires its owning tenant') WHERE
        NEW.repo_id IS NOT NULL AND NOT EXISTS(
            SELECT 1 FROM repos WHERE id = NEW.repo_id AND tenant_id = NEW.tenant_id);
    SELECT RAISE(ABORT, 'client unknown, disabled or narrower than the scope') WHERE NOT EXISTS(
        SELECT 1 FROM oauth_clients WHERE client_id = NEW.client_id
        AND disabled_ms IS NULL AND (NEW.scopes & ~max_scopes) = 0);
END;
CREATE TRIGGER oauth_grant_update BEFORE UPDATE ON oauth_grants BEGIN
    SELECT RAISE(ABORT, 'grant terms are immutable') WHERE
        NEW.id != OLD.id OR NEW.user_id != OLD.user_id OR NEW.client_id != OLD.client_id OR
        NEW.kind != OLD.kind OR NEW.scopes != OLD.scopes OR
        NEW.tenant_id IS NOT OLD.tenant_id OR NEW.repo_id IS NOT OLD.repo_id OR
        NEW.resource != OLD.resource OR NEW.name IS NOT OLD.name OR
        NEW.created_by IS NOT OLD.created_by OR NEW.created_session IS NOT OLD.created_session OR
        NEW.created_ms != OLD.created_ms OR NEW.expires_ms != OLD.expires_ms;
    SELECT RAISE(ABORT, 'grant revocation is final') WHERE OLD.revoked_ms IS NOT NULL AND
        (NEW.revoked_ms IS NOT OLD.revoked_ms OR NEW.revoked_reason IS NOT OLD.revoked_reason);
END;
CREATE TRIGGER oauth_grant_resource BEFORE INSERT ON oauth_grants BEGIN
    SELECT RAISE(ABORT, 'grant resource does not match its client') WHERE NOT EXISTS(
        SELECT 1 FROM oauth_clients WHERE client_id = NEW.client_id
            AND disabled_ms IS NULL AND resource = NEW.resource);
END;
CREATE TRIGGER oauth_grant_family BEFORE UPDATE OF refresh_family ON oauth_grants
WHEN OLD.refresh_family IS NOT NULL AND NEW.refresh_family IS NOT OLD.refresh_family BEGIN
    SELECT RAISE(ABORT, 'a refresh family is written once');
END;

CREATE TABLE oauth_codes(
    code_digest BLOB PRIMARY KEY NOT NULL CHECK(length(code_digest) = 32),
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    redirect_uri TEXT NOT NULL CHECK(length(redirect_uri) BETWEEN 1 AND 512),
    code_challenge TEXT NOT NULL CHECK(length(code_challenge) = 43),
    user_id BLOB NOT NULL REFERENCES users(id),
    scopes INTEGER NOT NULL CHECK(scopes BETWEEN 1 AND 4294967295),
    tenant_id BLOB REFERENCES tenants(id),
    repo_id BLOB REFERENCES repos(id),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    consumed_ms INTEGER,
    grant_id BLOB REFERENCES oauth_grants(id),
    resource INTEGER NOT NULL DEFAULT 1 CHECK(resource IN (1, 2)),
    CHECK(repo_id IS NULL OR tenant_id IS NOT NULL)
) WITHOUT ROWID;
CREATE INDEX oauth_codes_by_expiry ON oauth_codes(expires_ms);
CREATE INDEX oauth_codes_by_grant ON oauth_codes(grant_id) WHERE grant_id IS NOT NULL;
CREATE INDEX oauth_codes_by_client ON oauth_codes(client_id);
CREATE TRIGGER oauth_code_insert BEFORE INSERT ON oauth_codes BEGIN
    SELECT RAISE(ABORT, 'codes are issued unconsumed') WHERE
        NEW.consumed_ms IS NOT NULL OR NEW.grant_id IS NOT NULL;
END;
CREATE TRIGGER oauth_code_update BEFORE UPDATE ON oauth_codes BEGIN
    SELECT RAISE(ABORT, 'code terms are immutable') WHERE
        NEW.code_digest != OLD.code_digest OR NEW.client_id != OLD.client_id OR
        NEW.redirect_uri != OLD.redirect_uri OR NEW.code_challenge != OLD.code_challenge OR
        NEW.user_id != OLD.user_id OR NEW.scopes != OLD.scopes OR
        NEW.tenant_id IS NOT OLD.tenant_id OR NEW.repo_id IS NOT OLD.repo_id OR
        NEW.resource != OLD.resource OR
        NEW.created_ms != OLD.created_ms OR NEW.expires_ms != OLD.expires_ms;
    SELECT RAISE(ABORT, 'code consumption is one-way') WHERE
        OLD.consumed_ms IS NOT NULL AND NEW.consumed_ms IS NOT OLD.consumed_ms;
    SELECT RAISE(ABORT, 'code grant is set once') WHERE
        OLD.grant_id IS NOT NULL AND NEW.grant_id IS NOT OLD.grant_id;
END;
CREATE TRIGGER oauth_code_resource BEFORE INSERT ON oauth_codes BEGIN
    SELECT RAISE(ABORT, 'code resource does not match its client') WHERE NOT EXISTS(
        SELECT 1 FROM oauth_clients WHERE client_id = NEW.client_id
            AND disabled_ms IS NULL AND resource = NEW.resource);
END;

-- RFC 8628. status 0 pending, 1 approved, 2 denied, 3 redeemed.
CREATE TABLE oauth_device_codes(
    device_digest BLOB PRIMARY KEY NOT NULL CHECK(length(device_digest) = 32),
    user_code TEXT NOT NULL UNIQUE CHECK(length(user_code) = 8 AND user_code NOT GLOB '*[^BCDFGHJKLMNPQRSTVWXZ]*'),
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    scopes INTEGER NOT NULL CHECK(scopes BETWEEN 1 AND 4294967295),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status IN (0, 1, 2, 3)),
    user_id BLOB REFERENCES users(id),
    tenant_id BLOB REFERENCES tenants(id),
    repo_id BLOB REFERENCES repos(id),
    decided_ms INTEGER,
    grant_id BLOB REFERENCES oauth_grants(id),
    resource INTEGER NOT NULL DEFAULT 1 CHECK(resource IN (1, 2)),
    CHECK(repo_id IS NULL OR tenant_id IS NOT NULL)
) WITHOUT ROWID;
CREATE INDEX oauth_device_by_expiry ON oauth_device_codes(expires_ms);
CREATE INDEX oauth_device_pending ON oauth_device_codes(expires_ms) WHERE status = 0;
CREATE INDEX oauth_device_by_grant ON oauth_device_codes(grant_id) WHERE grant_id IS NOT NULL;
CREATE INDEX oauth_device_by_client ON oauth_device_codes(client_id);
CREATE TRIGGER oauth_device_insert BEFORE INSERT ON oauth_device_codes BEGIN
    SELECT RAISE(ABORT, 'device requests are issued pending') WHERE NEW.status != 0 OR
        NEW.user_id IS NOT NULL OR NEW.tenant_id IS NOT NULL OR NEW.repo_id IS NOT NULL OR
        NEW.decided_ms IS NOT NULL OR NEW.grant_id IS NOT NULL;
END;
CREATE TRIGGER oauth_device_update BEFORE UPDATE ON oauth_device_codes BEGIN
    SELECT RAISE(ABORT, 'device request terms are immutable') WHERE
        NEW.device_digest != OLD.device_digest OR NEW.user_code != OLD.user_code OR
        NEW.client_id != OLD.client_id OR NEW.resource != OLD.resource OR NEW.created_ms != OLD.created_ms OR
        NEW.expires_ms != OLD.expires_ms;
    SELECT RAISE(ABORT, 'device scopes only narrow, at approval') WHERE
        NEW.scopes != OLD.scopes AND NOT (OLD.status = 0 AND NEW.status = 1
        AND (NEW.scopes & ~OLD.scopes) = 0);
    SELECT RAISE(ABORT, 'invalid device status transition') WHERE NEW.status != OLD.status
        AND NOT ((OLD.status = 0 AND NEW.status IN (1, 2)) OR (OLD.status = 1 AND NEW.status = 3));
    SELECT RAISE(ABORT, 'device decision is written once') WHERE OLD.status != 0 AND (
        NEW.user_id IS NOT OLD.user_id OR NEW.tenant_id IS NOT OLD.tenant_id OR
        NEW.repo_id IS NOT OLD.repo_id OR NEW.decided_ms IS NOT OLD.decided_ms);
    SELECT RAISE(ABORT, 'device grant is set once') WHERE
        OLD.grant_id IS NOT NULL AND NEW.grant_id IS NOT OLD.grant_id;
END;
CREATE TRIGGER oauth_device_resource BEFORE INSERT ON oauth_device_codes BEGIN
    SELECT RAISE(ABORT, 'device resource does not match its client') WHERE NOT EXISTS(
        SELECT 1 FROM oauth_clients WHERE client_id = NEW.client_id
            AND disabled_ms IS NULL AND resource = NEW.resource);
END;

-- A rotated token is kept, so presenting it again is recognized as a replay and revokes the grant. superseded marks a
-- child whose parent was rotated again because the answer that carried it was lost.
CREATE TABLE oauth_refresh_tokens(
    token_digest BLOB PRIMARY KEY NOT NULL CHECK(length(token_digest) = 32),
    grant_id BLOB NOT NULL REFERENCES oauth_grants(id),
    generation INTEGER NOT NULL CHECK(generation >= 1),
    parent INTEGER CHECK(parent IS NULL OR parent < generation),
    created_ms INTEGER NOT NULL,
    idle_expires_ms INTEGER NOT NULL CHECK(idle_expires_ms > created_ms),
    rotated_ms INTEGER,
    superseded INTEGER NOT NULL DEFAULT 0 CHECK(superseded IN (0, 1)),
    UNIQUE(grant_id, generation)
) WITHOUT ROWID;
CREATE INDEX oauth_refresh_by_parent ON oauth_refresh_tokens(grant_id, parent);
CREATE INDEX oauth_refresh_by_expiry ON oauth_refresh_tokens(idle_expires_ms);
CREATE INDEX oauth_refresh_rotated ON oauth_refresh_tokens(rotated_ms) WHERE rotated_ms IS NOT NULL;
CREATE TRIGGER oauth_refresh_insert BEFORE INSERT ON oauth_refresh_tokens BEGIN
    SELECT RAISE(ABORT, 'refresh tokens are issued live') WHERE
        NEW.rotated_ms IS NOT NULL OR NEW.superseded != 0;
END;
CREATE TRIGGER oauth_refresh_update BEFORE UPDATE ON oauth_refresh_tokens BEGIN
    SELECT RAISE(ABORT, 'refresh token terms are immutable') WHERE
        NEW.token_digest != OLD.token_digest OR NEW.grant_id != OLD.grant_id OR
        NEW.generation != OLD.generation OR NEW.parent IS NOT OLD.parent OR
        NEW.created_ms != OLD.created_ms OR NEW.idle_expires_ms != OLD.idle_expires_ms;
    SELECT RAISE(ABORT, 'rotation is one-way') WHERE
        (OLD.rotated_ms IS NOT NULL AND NEW.rotated_ms IS NOT OLD.rotated_ms) OR
        (OLD.superseded = 1 AND NEW.superseded = 0);
END;

CREATE TABLE oauth_access_tokens(
    token_digest BLOB PRIMARY KEY NOT NULL CHECK(length(token_digest) = 32),
    grant_id BLOB NOT NULL REFERENCES oauth_grants(id),
    generation INTEGER NOT NULL,
    scopes INTEGER NOT NULL CHECK(scopes BETWEEN 1 AND 4294967295),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms)
) WITHOUT ROWID;
CREATE INDEX oauth_access_by_grant ON oauth_access_tokens(grant_id);
CREATE INDEX oauth_access_by_expiry ON oauth_access_tokens(expires_ms);
CREATE TRIGGER oauth_access_insert BEFORE INSERT ON oauth_access_tokens BEGIN
    SELECT RAISE(ABORT, 'access scope exceeds its grant') WHERE NOT EXISTS(
        SELECT 1 FROM oauth_grants WHERE id = NEW.grant_id AND (NEW.scopes & ~scopes) = 0);
END;
CREATE TRIGGER oauth_access_update BEFORE UPDATE ON oauth_access_tokens BEGIN
    SELECT RAISE(ABORT, 'access tokens are immutable');
END;

-- ========================
-- GitHub and source access
-- ========================

-- One GitHub App per organization that has its own, and at most one that organizations share (tenant_id NULL). A removed
-- App keeps its row, because installations name it, and loses its credentials. credentials counts their replacements.
-- sign_in_code is the random part of the address at which an organization's people sign in: whoever does not have it
-- cannot tell that there is such an organization.
CREATE TABLE github_apps(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB REFERENCES tenants(id),
    web_url TEXT NOT NULL CHECK(length(web_url) BETWEEN 8 AND 256),
    api_url TEXT NOT NULL CHECK(length(api_url) BETWEEN 8 AND 256),
    app_id INTEGER NOT NULL CHECK(app_id > 0),
    slug TEXT NOT NULL CHECK(length(slug) BETWEEN 1 AND 100),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100),
    owner TEXT NOT NULL CHECK(length(owner) BETWEEN 1 AND 128),
    owner_id INTEGER NOT NULL CHECK(owner_id > 0),
    html_url TEXT NOT NULL CHECK(length(html_url) BETWEEN 1 AND 256),
    client_id TEXT CHECK(length(client_id) BETWEEN 1 AND 128),
    sealed_key BLOB,
    sealed_client_secret BLOB,
    sealed_webhook_secret BLOB,
    credentials INTEGER NOT NULL DEFAULT 1 CHECK(credentials > 0),
    sign_in_code TEXT CHECK(length(sign_in_code) = 32),
    created_by BLOB REFERENCES users(id),
    created_ms INTEGER NOT NULL,
    removed_ms INTEGER,
    CHECK((sign_in_code IS NULL) = (tenant_id IS NULL OR removed_ms IS NOT NULL)),
    CHECK((sealed_key IS NULL) = (removed_ms IS NOT NULL)),
    CHECK(removed_ms IS NULL OR (sealed_client_secret IS NULL AND sealed_webhook_secret IS NULL)),
    CHECK(sealed_client_secret IS NULL OR client_id IS NOT NULL)
) WITHOUT ROWID;
CREATE UNIQUE INDEX github_apps_by_owner ON github_apps(COALESCE(tenant_id, x'')) WHERE removed_ms IS NULL;
CREATE UNIQUE INDEX github_apps_by_sign_in ON github_apps(sign_in_code) WHERE sign_in_code IS NOT NULL;
CREATE UNIQUE INDEX github_apps_by_app ON github_apps(app_id, api_url) WHERE removed_ms IS NULL;
CREATE TRIGGER github_app_update BEFORE UPDATE ON github_apps BEGIN
    SELECT RAISE(ABORT, 'GitHub App identity is immutable') WHERE
        NEW.id != OLD.id OR NEW.tenant_id IS NOT OLD.tenant_id OR NEW.app_id != OLD.app_id OR
        NEW.web_url != OLD.web_url OR NEW.api_url != OLD.api_url OR
        NEW.created_by IS NOT OLD.created_by OR NEW.created_ms != OLD.created_ms OR
        NEW.credentials < OLD.credentials;
    SELECT RAISE(ABORT, 'a removed GitHub App stays removed') WHERE OLD.removed_ms IS NOT NULL;
    -- Resealing only moves a value to a newer key: one sealed before a rotation cannot come back after it.
    SELECT RAISE(ABORT, 'sealed values only move forward') WHERE
        NEW.removed_ms IS NULL AND NEW.credentials = OLD.credentials AND (
        (NEW.sealed_webhook_secret IS NULL) != (OLD.sealed_webhook_secret IS NULL)
        OR (NEW.sealed_client_secret IS NULL) != (OLD.sealed_client_secret IS NULL)
        OR (NEW.sealed_key != OLD.sealed_key AND NOT (substr(NEW.sealed_key, 1, 1) = x'01'
            AND substr(NEW.sealed_key, 2, 4) > substr(OLD.sealed_key, 2, 4)))
        OR (NEW.sealed_client_secret != OLD.sealed_client_secret
            AND NOT (substr(NEW.sealed_client_secret, 1, 1) = x'01'
            AND substr(NEW.sealed_client_secret, 2, 4) > substr(OLD.sealed_client_secret, 2, 4)))
        OR (NEW.sealed_webhook_secret != OLD.sealed_webhook_secret
            AND NOT (substr(NEW.sealed_webhook_secret, 1, 1) = x'01'
            AND substr(NEW.sealed_webhook_secret, 2, 4) > substr(OLD.sealed_webhook_secret, 2, 4))));
END;

-- purpose 1 registers an App for tenant_id (NULL: the shared one) under the id app_id, which its webhook address names
-- before the App exists; purpose 2 installs the App app_id for tenant_id.
CREATE TABLE github_app_states(
    digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest) = 32),
    purpose INTEGER NOT NULL CHECK(purpose IN (1, 2)),
    user_id BLOB NOT NULL REFERENCES users(id),
    session_id BLOB NOT NULL CHECK(length(session_id) = 16),
    app_id BLOB NOT NULL CHECK(length(app_id) = 16),
    tenant_id BLOB REFERENCES tenants(id),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    used_ms INTEGER,
    CHECK(purpose = 1 OR tenant_id IS NOT NULL)
) WITHOUT ROWID;
CREATE INDEX github_app_states_by_user ON github_app_states(user_id, created_ms);
CREATE INDEX github_app_states_by_expiry ON github_app_states(expires_ms);
CREATE TRIGGER github_app_state_update BEFORE UPDATE ON github_app_states BEGIN
    SELECT RAISE(ABORT, 'a GitHub App state is immutable once written') WHERE
        NEW.digest != OLD.digest OR NEW.purpose != OLD.purpose OR
        NEW.user_id != OLD.user_id OR NEW.session_id != OLD.session_id OR
        NEW.app_id != OLD.app_id OR
        NEW.tenant_id IS NOT OLD.tenant_id OR NEW.created_ms != OLD.created_ms OR
        NEW.expires_ms != OLD.expires_ms OR
        (OLD.used_ms IS NOT NULL AND NEW.used_ms IS NOT OLD.used_ms);
END;

-- An installation nobody bound to a tenant is a known fact and grants nothing. runner_permissions and write_permissions
-- are the bits of the permission sets GitHub last reported.
CREATE TABLE installations(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    app_id BLOB NOT NULL REFERENCES github_apps(id),
    external_id TEXT NOT NULL CHECK(length(external_id) BETWEEN 1 AND 64),
    account_login TEXT NOT NULL CHECK(length(account_login) BETWEEN 1 AND 128),
    tenant_id BLOB REFERENCES tenants(id),
    bound_by BLOB REFERENCES users(id),
    bound_ms INTEGER,
    first_seen_ms INTEGER NOT NULL,
    suspended INTEGER NOT NULL DEFAULT 0 CHECK(suspended IN (0, 1)),
    account_id INTEGER CHECK(account_id > 0),
    account_personal INTEGER CHECK(account_personal IN (0,1)),
    permissions_valid INTEGER NOT NULL DEFAULT 0 CHECK(permissions_valid IN (0,1)),
    lifecycle_version INTEGER NOT NULL DEFAULT 0,
    runner_permissions INTEGER NOT NULL DEFAULT 0 CHECK(runner_permissions BETWEEN 0 AND 3),
    write_permissions INTEGER NOT NULL DEFAULT 0 CHECK(write_permissions BETWEEN 0 AND 7),
    -- Every repository of the installation, present and future, is added.
    follow INTEGER NOT NULL DEFAULT 0 CHECK(follow IN (0, 1)),
    CHECK((tenant_id IS NULL) = (bound_ms IS NULL)),
    UNIQUE(app_id, external_id)
) WITHOUT ROWID;
CREATE INDEX installations_by_tenant ON installations(tenant_id) WHERE tenant_id IS NOT NULL;
CREATE TRIGGER installation_update BEFORE UPDATE ON installations BEGIN
    SELECT RAISE(ABORT, 'installation identity is immutable') WHERE
        NEW.id != OLD.id OR NEW.app_id != OLD.app_id OR
        NEW.external_id != OLD.external_id OR NEW.first_seen_ms != OLD.first_seen_ms;
    SELECT RAISE(ABORT, 'an organization''s own App serves only that organization') WHERE
        NEW.tenant_id IS NOT NULL AND NEW.tenant_id IS NOT OLD.tenant_id AND EXISTS(
            SELECT 1 FROM github_apps WHERE id = NEW.app_id AND tenant_id != NEW.tenant_id);
    -- Rebinding to a different tenant must go through an explicit unbind, so a
    -- repository's owner never changes underneath running work.
    SELECT RAISE(ABORT, 'installation is already bound') WHERE
        OLD.tenant_id IS NOT NULL AND NEW.tenant_id IS NOT NULL
        AND NEW.tenant_id != OLD.tenant_id;
END;

-- Receipts of control events, so a redelivered webhook is recognized.
CREATE TABLE github_events(
    app_id BLOB NOT NULL CHECK(length(app_id) = 16),
    delivery TEXT NOT NULL CHECK(length(delivery) BETWEEN 1 AND 128),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    outcome TEXT NOT NULL CHECK(length(outcome) BETWEEN 1 AND 64),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY(app_id, delivery)
) WITHOUT ROWID;
CREATE INDEX github_events_by_age ON github_events(created_ms);

CREATE TABLE github_refresh(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=16),
    seq INTEGER NOT NULL DEFAULT 1,
    next_ms INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX github_refresh_due ON github_refresh(next_ms);

CREATE TABLE github_member_checks(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    user_id BLOB NOT NULL REFERENCES users(id),
    next_ms INTEGER NOT NULL,
    checked_ms INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    cursor BLOB CHECK(cursor IS NULL OR length(cursor) = 16),
    seq INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(tenant_id, user_id)
) WITHOUT ROWID;
CREATE INDEX github_member_checks_due ON github_member_checks(next_ms);
CREATE INDEX github_member_checks_user ON github_member_checks(user_id);

CREATE TABLE source_bindings(
    repo_id BLOB PRIMARY KEY NOT NULL,
    tenant_id BLOB NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    binding BLOB NOT NULL CHECK(length(binding) <= 32768),
    credential BLOB NOT NULL CHECK(length(credential) <= 32768),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
    installation_id BLOB REFERENCES installations(id),
    forge_repo_id INTEGER CHECK(forge_repo_id > 0),
    updated_ms INTEGER NOT NULL,
    -- 1: GitHub withdrew the access, so the binding returns when GitHub shows the repository again. A binding a person
    -- removed has 0 and stays removed.
    lost INTEGER NOT NULL DEFAULT 0 CHECK(lost IN (0, 1)),
    -- The remotes the repository had before it was renamed on GitHub, newest first, as a JSON array: a run recorded
    -- with one of them is still a run of this repository.
    former TEXT NOT NULL DEFAULT '[]' CHECK(length(former) <= 4096),
    CHECK((installation_id IS NULL) = (forge_repo_id IS NULL)),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id,id)
) WITHOUT ROWID;
-- Only a live binding claims its GitHub repository, so an installation another tenant binds later can be used there.
CREATE UNIQUE INDEX source_forge_repo ON source_bindings(installation_id,forge_repo_id)
    WHERE installation_id IS NOT NULL AND revoked = 0;
CREATE INDEX source_bindings_by_forge ON source_bindings(tenant_id, forge_repo_id)
    WHERE forge_repo_id IS NOT NULL;
CREATE TRIGGER source_owner_update BEFORE UPDATE ON source_bindings BEGIN
    SELECT RAISE(ABORT,'source ownership is immutable') WHERE
        NEW.repo_id != OLD.repo_id OR NEW.tenant_id != OLD.tenant_id;
END;

CREATE TABLE source_intake_tokens(
    token_digest BLOB PRIMARY KEY NOT NULL CHECK(length(token_digest) = 32),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    created_ms INTEGER NOT NULL,
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX intake_token_by_repo ON source_intake_tokens(repo_id);

CREATE TABLE source_audit(
    seq INTEGER PRIMARY KEY,
    tenant_id BLOB NOT NULL,
    repo_id BLOB NOT NULL,
    version INTEGER NOT NULL,
    actor BLOB,
    action TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    FOREIGN KEY(tenant_id,repo_id) REFERENCES repos(tenant_id,id)
);

-- ===========================
-- Intake: what asks for a run
-- ===========================

-- state 0 pending, 1 validated, 2 ignored, 3 failed, 4 dispatched. authentication 0 is a change the controller observed
-- itself, 1 a hook token, 2 a signed webhook: it decides whether a run may use protected caches and secrets.
CREATE TABLE webhook_deliveries(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    provider TEXT NOT NULL CHECK(length(provider) BETWEEN 1 AND 32),
    external_id TEXT NOT NULL CHECK(length(external_id) BETWEEN 1 AND 128),
    event TEXT NOT NULL CHECK(length(event) BETWEEN 1 AND 64),
    ref_name TEXT CHECK(ref_name IS NULL OR length(ref_name) BETWEEN 1 AND 1024),
    old_sha TEXT CHECK(old_sha IS NULL OR length(old_sha) BETWEEN 1 AND 64),
    new_sha TEXT CHECK(new_sha IS NULL OR length(new_sha) BETWEEN 1 AND 64),
    state INTEGER NOT NULL DEFAULT 0 CHECK(state IN (0, 1, 2, 3, 4)),
    reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 128),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    next_attempt_ms INTEGER,
    received_ms INTEGER NOT NULL,
    settled_ms INTEGER,
    run_id BLOB REFERENCES runs(id),
    authentication INTEGER NOT NULL DEFAULT 0 CHECK(authentication IN (0, 1, 2)),
    subject TEXT CHECK(subject IS NULL OR length(subject) BETWEEN 1 AND 256),
    author TEXT CHECK(author IS NULL OR length(author) BETWEEN 1 AND 128),
    -- The account the webhook names as its sender, so that a person linked to it finds the runs it made.
    sender_id INTEGER CHECK(sender_id IS NULL OR sender_id > 0),
    -- The slug of the GitHub App whose bot is that account, where it is one.
    sender_app TEXT CHECK(sender_app IS NULL OR length(sender_app) BETWEEN 1 AND 100),
    -- Why the delivery, or a pipeline it matched, did not run, in words for its author.
    detail TEXT CHECK(detail IS NULL OR length(detail) BETWEEN 1 AND 1024),
    CHECK((state = 0) = (settled_ms IS NULL)),
    CHECK((state = 4) = (run_id IS NOT NULL)),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id),
    UNIQUE(tenant_id, repo_id, provider, external_id)
) WITHOUT ROWID;
CREATE INDEX deliveries_pending_by_repo ON webhook_deliveries(repo_id) WHERE state IN (0, 1);
CREATE INDEX deliveries_by_repo ON webhook_deliveries(tenant_id, repo_id, received_ms);
CREATE INDEX deliveries_failed ON webhook_deliveries(tenant_id, repo_id, received_ms) WHERE state = 3;
CREATE INDEX deliveries_by_settled ON webhook_deliveries(settled_ms) WHERE state NOT IN (0, 1);
CREATE INDEX deliveries_open ON webhook_deliveries(state, received_ms) WHERE state IN (0, 1);
CREATE INDEX deliveries_dispatched ON webhook_deliveries(tenant_id, repo_id, ref_name, settled_ms)
    WHERE state = 4;
CREATE TRIGGER delivery_terms_immutable BEFORE UPDATE ON webhook_deliveries
WHEN NEW.id != OLD.id OR NEW.tenant_id != OLD.tenant_id OR NEW.repo_id != OLD.repo_id
  OR NEW.provider != OLD.provider OR NEW.external_id != OLD.external_id
  OR NEW.event != OLD.event OR NEW.ref_name IS NOT OLD.ref_name
  OR NEW.old_sha IS NOT OLD.old_sha OR NEW.new_sha IS NOT OLD.new_sha
  OR NEW.received_ms != OLD.received_ms
  OR NEW.authentication != OLD.authentication
  OR (OLD.run_id IS NOT NULL AND NEW.run_id IS NOT OLD.run_id)
  OR (OLD.state NOT IN (0, 1) AND NEW.state != OLD.state)
BEGIN
    SELECT RAISE(ABORT, 'delivery terms are immutable');
END;

-- What Git refs cannot prove about a pull request. The row leaves with its delivery.
CREATE TABLE pr_deliveries(
    delivery_id BLOB PRIMARY KEY NOT NULL REFERENCES webhook_deliveries(id) ON DELETE CASCADE,
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    number INTEGER NOT NULL CHECK(number > 0),
    action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 32),
    draft INTEGER NOT NULL DEFAULT 0 CHECK(draft IN (0, 1)),
    head_ref TEXT NOT NULL CHECK(length(head_ref) BETWEEN 1 AND 512),
    head_sha TEXT NOT NULL CHECK(length(head_sha) = 40 OR length(head_sha) = 64),
    head_repo_id INTEGER NOT NULL CHECK(head_repo_id > 0),
    base_ref TEXT NOT NULL CHECK(length(base_ref) BETWEEN 1 AND 512),
    base_sha TEXT NOT NULL CHECK(length(base_sha) = 40 OR length(base_sha) = 64),
    merge_sha TEXT CHECK(merge_sha IS NULL OR length(merge_sha) = 40 OR length(merge_sha) = 64),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE TRIGGER pr_terms_insert BEFORE INSERT ON pr_deliveries BEGIN
    SELECT RAISE(ABORT, 'pull request ownership mismatch') WHERE NOT EXISTS(
        SELECT 1 FROM webhook_deliveries d
        WHERE d.id = NEW.delivery_id AND d.tenant_id = NEW.tenant_id AND d.repo_id = NEW.repo_id);
END;
CREATE TRIGGER pr_terms_immutable BEFORE UPDATE ON pr_deliveries BEGIN
    SELECT RAISE(ABORT, 'pull request terms are immutable');
END;

CREATE TABLE merge_deliveries(
    delivery_id BLOB PRIMARY KEY NOT NULL REFERENCES webhook_deliveries(id) ON DELETE CASCADE,
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 32),
    head_ref TEXT NOT NULL CHECK(length(head_ref) BETWEEN 1 AND 512),
    head_sha TEXT NOT NULL CHECK(length(head_sha) = 40 OR length(head_sha) = 64),
    base_ref TEXT NOT NULL CHECK(length(base_ref) BETWEEN 1 AND 512),
    base_sha TEXT NOT NULL CHECK(length(base_sha) = 40 OR length(base_sha) = 64),
    head_repo_id INTEGER NOT NULL CHECK(head_repo_id > 0),
    reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 64),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE TRIGGER merge_terms_insert BEFORE INSERT ON merge_deliveries BEGIN
    SELECT RAISE(ABORT, 'merge group ownership mismatch') WHERE NOT EXISTS(
        SELECT 1 FROM webhook_deliveries d
        WHERE d.id = NEW.delivery_id AND d.tenant_id = NEW.tenant_id AND d.repo_id = NEW.repo_id);
END;
CREATE TRIGGER merge_terms_immutable BEFORE UPDATE ON merge_deliveries
WHEN NEW.delivery_id != OLD.delivery_id OR NEW.tenant_id != OLD.tenant_id
  OR NEW.repo_id != OLD.repo_id OR NEW.action != OLD.action
  OR NEW.head_ref != OLD.head_ref OR NEW.head_sha != OLD.head_sha
  OR NEW.base_ref != OLD.base_ref OR NEW.base_sha != OLD.base_sha
  OR NEW.head_repo_id != OLD.head_repo_id
  OR (OLD.reason IS NOT NULL AND NEW.reason IS NOT OLD.reason)
BEGIN
    SELECT RAISE(ABORT, 'merge group terms are immutable');
END;

CREATE TABLE runner_deliveries(
    delivery_id BLOB PRIMARY KEY NOT NULL REFERENCES webhook_deliveries(id) ON DELETE CASCADE,
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 32),
    job_id INTEGER NOT NULL CHECK(job_id > 0),
    run_id INTEGER NOT NULL CHECK(run_id > 0),
    labels TEXT NOT NULL CHECK(length(labels) <= 512),
    runner TEXT CHECK(runner IS NULL OR length(runner) BETWEEN 1 AND 128),
    conclusion TEXT CHECK(conclusion IS NULL OR length(conclusion) BETWEEN 1 AND 32),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE TRIGGER runner_terms_insert BEFORE INSERT ON runner_deliveries BEGIN
    SELECT RAISE(ABORT, 'runner delivery ownership mismatch') WHERE NOT EXISTS(
        SELECT 1 FROM webhook_deliveries d
        WHERE d.id = NEW.delivery_id AND d.tenant_id = NEW.tenant_id AND d.repo_id = NEW.repo_id);
END;
CREATE TRIGGER runner_terms_immutable BEFORE UPDATE ON runner_deliveries
WHEN NEW.delivery_id != OLD.delivery_id OR NEW.tenant_id != OLD.tenant_id
  OR NEW.repo_id != OLD.repo_id OR NEW.action != OLD.action
  OR NEW.job_id != OLD.job_id OR NEW.run_id != OLD.run_id
  OR NEW.labels != OLD.labels OR NEW.runner IS NOT OLD.runner
  OR NEW.conclusion IS NOT OLD.conclusion
BEGIN
    SELECT RAISE(ABORT, 'runner delivery terms are immutable');
END;

CREATE TABLE poll_configs(
    repo_id BLOB PRIMARY KEY NOT NULL CHECK(length(repo_id) = 16),
    tenant_id BLOB NOT NULL,
    interval_ms INTEGER NOT NULL CHECK(interval_ms BETWEEN 10000 AND 86400000),
    refs TEXT NOT NULL CHECK(length(refs) <= 8192),
    next_poll_ms INTEGER NOT NULL,
    failures INTEGER NOT NULL DEFAULT 0 CHECK(failures >= 0),
    last_error TEXT CHECK(last_error IS NULL OR length(last_error) <= 256),
    -- NULL until the first successful poll: initial discovery records the baseline silently and admits nothing.
    baseline_ms INTEGER,
    updated_ms INTEGER NOT NULL,
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id,id)
) WITHOUT ROWID;
CREATE INDEX poll_due ON poll_configs(next_poll_ms);
CREATE TRIGGER poll_owner_update BEFORE UPDATE ON poll_configs BEGIN
    SELECT RAISE(ABORT,'poll ownership is immutable') WHERE
        NEW.repo_id != OLD.repo_id OR NEW.tenant_id != OLD.tenant_id;
END;

-- The last tip seen of each ref. It moves in the transaction that admits the delivery it caused, or not at all.
CREATE TABLE poll_observations(
    repo_id BLOB NOT NULL,
    tenant_id BLOB NOT NULL,
    ref_name TEXT NOT NULL CHECK(length(ref_name) BETWEEN 1 AND 1024),
    oid TEXT NOT NULL,
    peeled TEXT,
    -- The delivery this observation admitted, when it produced one; provenance only, deliveries purge on their own
    -- schedule.
    delivery_id BLOB,
    observed_ms INTEGER NOT NULL,
    PRIMARY KEY(repo_id, ref_name),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id,id)
) WITHOUT ROWID;
CREATE TRIGGER poll_observation_update BEFORE UPDATE ON poll_observations BEGIN
    SELECT RAISE(ABORT,'poll observation ownership is immutable') WHERE
        NEW.repo_id != OLD.repo_id OR NEW.tenant_id != OLD.tenant_id;
END;

CREATE TABLE schedules(
    repo_id BLOB PRIMARY KEY NOT NULL REFERENCES repos(id) CHECK(length(repo_id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id) CHECK(length(tenant_id) = 16),
    cron TEXT NOT NULL CHECK(length(cron) BETWEEN 1 AND 128),
    ref_name TEXT NOT NULL CHECK(length(ref_name) BETWEEN 1 AND 1024),
    -- 0 skips an occurrence whose previous run is still going, 1 cancels that run and starts this one.
    overlap INTEGER NOT NULL CHECK(overlap IN (0, 1)),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    next_at_ms INTEGER NOT NULL,
    last_at_ms INTEGER,
    last_run_id BLOB REFERENCES runs(id),
    updated_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX schedules_due ON schedules(next_at_ms) WHERE enabled = 1;

CREATE TABLE schedule_occurrences(
    schedule_id BLOB NOT NULL REFERENCES schedules(repo_id),
    at_ms INTEGER NOT NULL,
    tenant_id BLOB NOT NULL REFERENCES tenants(id) CHECK(length(tenant_id) = 16),
    -- 1 claimed, 2 dispatched, 3 skipped for overlap, 4 missed while the controller was down, 5 suspended with its
    -- tenant, 6 failed to dispatch.
    state INTEGER NOT NULL CHECK(state IN (1, 2, 3, 4, 5, 6)),
    claimed_ms INTEGER,
    settled_ms INTEGER,
    run_id BLOB REFERENCES runs(id),
    -- Instants this one row accounts for beyond its own: the older occurrences of a catch-up.
    skipped INTEGER NOT NULL DEFAULT 0 CHECK(skipped >= 0),
    reason TEXT CHECK(length(reason) <= 64),
    PRIMARY KEY(schedule_id, at_ms)
) WITHOUT ROWID;
CREATE INDEX schedule_occurrences_by_claim ON schedule_occurrences(state, claimed_ms);
CREATE INDEX schedule_occurrences_by_age ON schedule_occurrences(settled_ms);

-- =======================
-- Runs, jobs and attempts
-- =======================

-- state is what the run looks like from its jobs, kept by triggers on `jobs`: 0 waiting, 1 under way, and from 16 the
-- outcome in the numbering of jobs.state_code.
CREATE TABLE runs(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    repo_id BLOB NOT NULL REFERENCES repos(id),
    source_sha TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0, 1)),
    pipeline TEXT CHECK(pipeline IS NULL OR length(pipeline) BETWEEN 1 AND 64),
    reuse_fresh INTEGER NOT NULL DEFAULT 0 CHECK(reuse_fresh IN (0, 1)),
    state INTEGER NOT NULL DEFAULT 0 CHECK(state IN (0, 1, 16, 17, 18, 19, 20, 21, 22)),
    -- When the first job got a worker, when the last one ended, and when a finished run was last put back to work, on
    -- the clock of the jobs' own times.
    started_ms INTEGER,
    finished_ms INTEGER,
    rerun_ms INTEGER,
    -- The median length of the runs before it that it can be compared with.
    usual_ms INTEGER CHECK(usual_ms IS NULL OR usual_ms >= 0),
    -- The provenance's, repeated because the index below needs it beside the state.
    trigger TEXT,
    -- What people call it by: the runs of a repository are counted from 1.
    number INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX runs_by_tenant ON runs(tenant_id, created_ms);
CREATE INDEX runs_by_repo ON runs(tenant_id, repo_id, created_ms);
CREATE INDEX runs_by_number ON runs(tenant_id, repo_id, number, created_ms);
CREATE INDEX runs_by_sha ON runs(tenant_id, repo_id, source_sha, created_ms);
CREATE INDEX runs_by_state ON runs(tenant_id, repo_id, state, created_ms);
CREATE INDEX runs_by_pipeline ON runs(tenant_id, repo_id, pipeline, created_ms) WHERE pipeline IS NOT NULL;
CREATE INDEX runs_by_pipeline_state ON runs(tenant_id, repo_id, pipeline, state, created_ms) WHERE pipeline IS NOT NULL;
-- The runs a new one is compared with: passed at the first try, or with nothing but failures that are allowed, without being asked for fresh execution.
CREATE INDEX runs_usual ON runs(tenant_id, repo_id, trigger, pipeline, finished_ms)
    WHERE state IN (16, 18) AND rerun_ms IS NULL AND reuse_fresh = 0;
CREATE TRIGGER run_owner_insert BEFORE INSERT ON runs BEGIN
    SELECT RAISE(ABORT, 'run ownership mismatch') WHERE NOT EXISTS(SELECT 1 FROM repos WHERE id=NEW.repo_id AND tenant_id=NEW.tenant_id);
END;
CREATE TRIGGER run_owner_update BEFORE UPDATE OF tenant_id, repo_id ON runs BEGIN
    SELECT RAISE(ABORT, 'run ownership mismatch') WHERE NEW.tenant_id != OLD.tenant_id OR NOT EXISTS(SELECT 1 FROM repos WHERE id=NEW.repo_id AND tenant_id=NEW.tenant_id);
END;

-- The compiled pipeline, as `sentinel_pipeline::run::RunSpec` encodes it. Every attempt and every rerun executes these
-- bytes.
CREATE TABLE run_specs(
    run_id BLOB PRIMARY KEY NOT NULL REFERENCES runs(id),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    spec BLOB NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER spec_owner_insert BEFORE INSERT ON run_specs BEGIN
    SELECT RAISE(ABORT, 'spec ownership mismatch') WHERE NOT EXISTS(SELECT 1 FROM runs WHERE id=NEW.run_id AND tenant_id=NEW.tenant_id);
END;
CREATE TRIGGER spec_owner_update BEFORE UPDATE OF tenant_id, run_id ON run_specs BEGIN
    SELECT RAISE(ABORT, 'spec ownership mismatch') WHERE NOT EXISTS(SELECT 1 FROM runs WHERE id=NEW.run_id AND tenant_id=NEW.tenant_id);
END;
CREATE TRIGGER run_spec_immutable BEFORE UPDATE ON run_specs BEGIN
    SELECT RAISE(ABORT, 'run spec is immutable');
END;

-- What a run was created from, written with it. pipeline_sha is where the pipeline file was read, which can differ from
-- what is checked out.
CREATE TABLE run_provenance(
    run_id BLOB PRIMARY KEY NOT NULL REFERENCES runs(id),
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    trigger TEXT NOT NULL CHECK(length(trigger) BETWEEN 1 AND 32),
    delivery_id BLOB REFERENCES webhook_deliveries(id),
    provider TEXT CHECK(provider IS NULL OR length(provider) BETWEEN 1 AND 32),
    ref_name TEXT CHECK(ref_name IS NULL OR length(ref_name) BETWEEN 1 AND 1024),
    old_sha TEXT CHECK(old_sha IS NULL OR length(old_sha) BETWEEN 1 AND 64),
    new_sha TEXT CHECK(new_sha IS NULL OR length(new_sha) BETWEEN 1 AND 64),
    head_sha TEXT CHECK(head_sha IS NULL OR length(head_sha) BETWEEN 1 AND 64),
    base_sha TEXT CHECK(base_sha IS NULL OR length(base_sha) BETWEEN 1 AND 64),
    merge_sha TEXT CHECK(merge_sha IS NULL OR length(merge_sha) BETWEEN 1 AND 64),
    pipeline_sha TEXT NOT NULL CHECK(length(pipeline_sha) BETWEEN 1 AND 64),
    pipeline_path TEXT CHECK(pipeline_path IS NULL OR length(pipeline_path) BETWEEN 1 AND 1024),
    pipeline_digest BLOB NOT NULL CHECK(length(pipeline_digest) = 16),
    pr_number INTEGER CHECK(pr_number IS NULL OR pr_number > 0),
    created_ms INTEGER NOT NULL,
    actor_user_id BLOB CHECK(actor_user_id IS NULL OR length(actor_user_id) = 16),
    group_ref TEXT CHECK(group_ref IS NULL OR length(group_ref) BETWEEN 1 AND 1024),
    sender_id INTEGER,
    -- As the delivery says, here for its index.
    author TEXT,
    CHECK((delivery_id IS NULL) = (provider IS NULL)),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE INDEX provenance_by_ref ON run_provenance(tenant_id, repo_id, ref_name, created_ms)
    WHERE ref_name IS NOT NULL;
CREATE INDEX provenance_by_pr ON run_provenance(tenant_id, repo_id, pr_number, created_ms)
    WHERE pr_number IS NOT NULL;
CREATE INDEX provenance_by_sender ON run_provenance(tenant_id, repo_id, sender_id, created_ms)
    WHERE sender_id IS NOT NULL;
CREATE INDEX provenance_by_author ON run_provenance(tenant_id, repo_id, author, created_ms)
    WHERE author IS NOT NULL;
CREATE INDEX provenance_by_trigger ON run_provenance(tenant_id, repo_id, trigger, created_ms);
CREATE INDEX provenance_by_actor ON run_provenance(tenant_id, repo_id, actor_user_id, created_ms)
    WHERE actor_user_id IS NOT NULL;
-- Runs of a branch itself: a pull request and a merge group are recorded under their base branch.
CREATE INDEX provenance_by_branch ON run_provenance(tenant_id, repo_id, ref_name, created_ms)
    WHERE trigger NOT IN ('pull_request', 'merge_group');
CREATE INDEX provenance_by_delivery ON run_provenance(delivery_id) WHERE delivery_id IS NOT NULL;
CREATE TRIGGER provenance_owner_insert BEFORE INSERT ON run_provenance BEGIN
    SELECT RAISE(ABORT, 'provenance ownership mismatch') WHERE NOT EXISTS(
        SELECT 1 FROM runs WHERE id = NEW.run_id AND tenant_id = NEW.tenant_id
          AND repo_id = NEW.repo_id);
    SELECT RAISE(ABORT, 'provenance delivery mismatch') WHERE NEW.delivery_id IS NOT NULL
      AND NOT EXISTS(
        SELECT 1 FROM webhook_deliveries d
        WHERE d.id = NEW.delivery_id AND d.tenant_id = NEW.tenant_id AND d.repo_id = NEW.repo_id);
END;
CREATE TRIGGER provenance_immutable BEFORE UPDATE ON run_provenance BEGIN
    SELECT RAISE(ABORT, 'run provenance is written once');
END;
CREATE TRIGGER provenance_undeletable BEFORE DELETE ON run_provenance BEGIN
    SELECT RAISE(ABORT, 'run provenance is written once');
END;
CREATE TRIGGER provenance_marks_pull_request AFTER INSERT ON run_provenance
WHEN NEW.trigger = 'pull_request' BEGIN
    UPDATE jobs SET pull_request = 1 WHERE run_id = NEW.run_id;
END;

-- What each checkout of a run resolved to, so a rerun fetches the same commits.
CREATE TABLE run_sources(
    tenant_id BLOB NOT NULL REFERENCES tenants(id) CHECK(length(tenant_id) = 16),
    run_id BLOB NOT NULL REFERENCES runs(id) CHECK(length(run_id) = 16),
    -- The job's index in the compiled pipeline: the spec is immutable, so it is the job's identity here.
    job_index INTEGER NOT NULL CHECK(job_index >= 0),
    -- 0 is the run's own checkout at the workspace root; the rest are the job's declared checkouts.
    checkout_index INTEGER NOT NULL CHECK(checkout_index >= 0),
    repo_id BLOB NOT NULL REFERENCES repos(id) CHECK(length(repo_id) = 16),
    -- The repository's name in its tenant, kept as it was at dispatch so a later rename does not rewrite what a
    -- run read.
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 256),
    path TEXT NOT NULL CHECK(length(path) <= 256),
    ref_name TEXT CHECK(length(ref_name) <= 1024),
    revision TEXT NOT NULL CHECK(length(revision) BETWEEN 40 AND 64),
    -- The checkout's history selection; the compiled spec keeps the exact depth and this keeps the fact.
    history TEXT NOT NULL CHECK(length(history) <= 16),
    resolved_ms INTEGER NOT NULL,
    PRIMARY KEY(run_id, job_index, checkout_index)
) WITHOUT ROWID;
CREATE TRIGGER run_sources_immutable BEFORE UPDATE ON run_sources BEGIN
    SELECT RAISE(ABORT, 'a source manifest row is immutable');
END;

-- What placement reads is copied here from the spec when the run is created, so the queue never decodes one. state_code 0
-- blocked, 1 queued, 2 leased, 3 preparing, 4 running, 5 finalizing, then 16 passed, 17 skipped, 18 failed as
-- the pipeline allows, 19 canceled, 20 timed out, 21 failed, 22 failed by the infrastructure. may_fail says it allows that. The image columns are written once: every attempt runs the
-- same bytes. runtime holds the capability bits the job asks for. repeatable says the pipeline allows its steps to run
-- twice, lost_reruns how often it ran again after an infrastructure fault since it was last put to work, lost_worker which
-- worker lost it.
CREATE TABLE jobs(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    run_id BLOB NOT NULL REFERENCES runs(id),
    name TEXT NOT NULL,
    state_code INTEGER NOT NULL,
    fence INTEGER NOT NULL DEFAULT 0,
    priority INTEGER NOT NULL,
    created_seq INTEGER NOT NULL,
    cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0, 1)),
    failure_class INTEGER,
    queued_ms INTEGER,
    leased_ms INTEGER,
    preparing_ms INTEGER,
    running_ms INTEGER,
    finalizing_ms INTEGER,
    terminal_ms INTEGER,
    spec_index INTEGER NOT NULL DEFAULT 0,
    image_digest TEXT CHECK(image_digest IS NULL OR (length(image_digest) = 71 AND image_digest LIKE 'sha256:%')),
    image_platform TEXT CHECK(image_platform IS NULL OR length(image_platform) BETWEEN 5 AND 64),
    cpu_millis INTEGER NOT NULL DEFAULT 0 CHECK(cpu_millis >= 0),
    memory_bytes INTEGER NOT NULL DEFAULT 0 CHECK(memory_bytes >= 0),
    timeout_ms INTEGER NOT NULL DEFAULT 0 CHECK(timeout_ms >= 0),
    disk_bytes INTEGER NOT NULL DEFAULT 0 CHECK(disk_bytes >= 0),
    arch TEXT,
    labels BLOB NOT NULL DEFAULT X'',
    concurrency_group TEXT,
    repo_id BLOB,
    pull_request INTEGER NOT NULL DEFAULT 0 CHECK(pull_request IN (0, 1)),
    image_name TEXT CHECK(image_name IS NULL OR length(image_name) BETWEEN 1 AND 255),
    runtime INTEGER NOT NULL DEFAULT 0,
    outputs TEXT CHECK(outputs IS NULL OR length(outputs) <= 16384),
    locks INTEGER NOT NULL DEFAULT 0 CHECK(locks >= 0),
    lock_wait TEXT CHECK(lock_wait IS NULL OR length(lock_wait) BETWEEN 1 AND 128),
    usual_ms INTEGER CHECK(usual_ms IS NULL OR usual_ms >= 0),
    -- Why it is skipped, as `runs::SkipReason`. 1 stands from the start for a job the change does not concern.
    skip INTEGER CHECK(skip IS NULL OR skip BETWEEN 1 AND 4),
    repeatable INTEGER NOT NULL DEFAULT 0 CHECK(repeatable IN (0, 1)),
    lost_reruns INTEGER NOT NULL DEFAULT 0 CHECK(lost_reruns >= 0),
    lost_worker BLOB CHECK(lost_worker IS NULL OR length(lost_worker) = 16),
    may_fail INTEGER NOT NULL DEFAULT 0 CHECK(may_fail IN (0, 1)),
    UNIQUE(run_id, name)
) WITHOUT ROWID;
CREATE INDEX jobs_by_run ON jobs(run_id);
CREATE INDEX jobs_queued_since ON jobs(queued_ms) WHERE state_code = 1;
CREATE INDEX jobs_ready_large ON jobs(cpu_millis) WHERE state_code = 1 AND cpu_millis >= 8000;
CREATE INDEX jobs_ready_repo ON jobs(tenant_id, repo_id, priority, queued_ms, created_seq) WHERE state_code = 1;
CREATE INDEX jobs_ready_pr ON jobs(tenant_id, repo_id, priority, queued_ms, created_seq)
    WHERE state_code = 1 AND pull_request = 1;
CREATE INDEX jobs_waiting ON jobs(tenant_id, queued_ms, created_seq) WHERE state_code IN (0, 1);
-- Live jobs only: a concurrency group is asked who is ahead now, never what it ever ran.
CREATE INDEX jobs_live_group ON jobs(tenant_id, repo_id, concurrency_group)
    WHERE concurrency_group IS NOT NULL AND state_code < 16;
CREATE TRIGGER job_owner_insert BEFORE INSERT ON jobs BEGIN
    SELECT RAISE(ABORT, 'job ownership mismatch') WHERE NOT EXISTS(SELECT 1 FROM runs WHERE id=NEW.run_id AND tenant_id=NEW.tenant_id);
END;
CREATE TRIGGER job_owner_update BEFORE UPDATE OF tenant_id, run_id ON jobs BEGIN
    SELECT RAISE(ABORT, 'job ownership mismatch') WHERE NEW.tenant_id != OLD.tenant_id OR NOT EXISTS(SELECT 1 FROM runs WHERE id=NEW.run_id AND tenant_id=NEW.tenant_id);
END;
CREATE TRIGGER job_image_written_once BEFORE UPDATE OF image_digest, image_platform ON jobs
WHEN (OLD.image_digest IS NOT NULL AND NEW.image_digest IS NOT OLD.image_digest)
  OR (OLD.image_platform IS NOT NULL AND NEW.image_platform IS NOT OLD.image_platform) BEGIN
    SELECT RAISE(ABORT, 'image resolution is written once');
END;
-- A job that starts puts its run under way whatever the others do, so only a job that stops has to read them.
CREATE TRIGGER run_state_started AFTER UPDATE OF state_code ON jobs
WHEN NEW.state_code BETWEEN 2 AND 15 AND OLD.state_code NOT BETWEEN 2 AND 15 BEGIN
    UPDATE runs SET state = 1, started_ms = COALESCE(started_ms, NEW.leased_ms)
    WHERE id = NEW.run_id AND (state != 1 OR started_ms IS NULL);
END;
CREATE TRIGGER run_state_settled AFTER UPDATE OF state_code ON jobs
WHEN NEW.state_code != OLD.state_code AND NEW.state_code NOT BETWEEN 2 AND 15
    AND MAX(NEW.state_code, OLD.state_code) > 1 BEGIN
    UPDATE runs SET state = a.state,
        started_ms = CASE WHEN a.state = 0 OR (a.state = 1 AND runs.state > 1) THEN NULL ELSE started_ms END,
        finished_ms = CASE WHEN a.state > 1 THEN a.ended_ms END
    FROM (
        SELECT CASE
            WHEN MIN(state_code) < 16 THEN MAX(state_code BETWEEN 2 AND 15 OR state_code IN (16, 18, 19, 20, 21, 22))
            WHEN MIN(state_code) = 17 AND MAX(state_code) = 17 THEN 17
            ELSE MAX(CASE state_code WHEN 17 THEN 16 ELSE state_code END) END AS state,
            MAX(terminal_ms) AS ended_ms
        FROM jobs WHERE run_id = NEW.run_id) AS a
    WHERE runs.id = NEW.run_id AND runs.state != a.state;
END;
CREATE TRIGGER run_state_added AFTER INSERT ON jobs
WHEN NEW.state_code > 1 OR (SELECT state FROM runs WHERE id = NEW.run_id) != 0 BEGIN
    UPDATE runs SET state = a.state FROM (
        SELECT CASE
            WHEN MIN(state_code) < 16 THEN MAX(state_code BETWEEN 2 AND 15 OR state_code IN (16, 18, 19, 20, 21, 22))
            WHEN MIN(state_code) = 17 AND MAX(state_code) = 17 THEN 17
            ELSE MAX(CASE state_code WHEN 17 THEN 16 ELSE state_code END) END AS state
        FROM jobs WHERE run_id = NEW.run_id) AS a
    WHERE runs.id = NEW.run_id AND runs.state != a.state;
END;

CREATE TABLE job_locks(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    job_id BLOB NOT NULL REFERENCES jobs(id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
    wait_ms INTEGER NOT NULL CHECK(wait_ms > 0),
    PRIMARY KEY(tenant_id, job_id, name)
) WITHOUT ROWID;
CREATE INDEX job_locks_by_name ON job_locks(tenant_id, name, job_id);

CREATE TABLE resource_locks(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
    job_id BLOB NOT NULL REFERENCES jobs(id),
    run_id BLOB NOT NULL REFERENCES runs(id),
    attempt_id BLOB NOT NULL CHECK(length(attempt_id) = 16),
    fence INTEGER NOT NULL CHECK(fence > 0),
    acquired_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, name)
) WITHOUT ROWID;

-- An attempt is over at released_ms: nothing more is accepted from it. The attempt is also the reservation, and the
-- machine may still be putting away what it left, so it holds its share of the worker until freed_ms. log_state 0 pending,
-- 1 incomplete, 2 complete.
CREATE TABLE attempts(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    job_id BLOB NOT NULL REFERENCES jobs(id),
    fence INTEGER NOT NULL,
    worker_id BLOB NOT NULL CHECK(length(worker_id) = 16),
    lease_until_ms INTEGER NOT NULL,
    cpu_millis INTEGER NOT NULL DEFAULT 0 CHECK(cpu_millis >= 0),
    memory_bytes INTEGER NOT NULL DEFAULT 0 CHECK(memory_bytes >= 0),
    offered_ms INTEGER NOT NULL DEFAULT 0,
    acked_ms INTEGER,
    released_ms INTEGER,
    freed_ms INTEGER,
    failure_class INTEGER,
    summary BLOB CHECK(summary IS NULL OR length(summary) <= 32768),
    log_state INTEGER NOT NULL DEFAULT 0 CHECK(log_state IN (0, 1, 2)),
    disk_bytes INTEGER NOT NULL DEFAULT 0 CHECK(disk_bytes >= 0),
    repo_id BLOB,
    log_bytes INTEGER NOT NULL DEFAULT 0,
    log_expires_ms INTEGER,
    log_expired_ms INTEGER,
    UNIQUE(job_id, fence)
) WITHOUT ROWID;
CREATE INDEX attempts_pending_ack ON attempts(offered_ms) WHERE acked_ms IS NULL AND released_ms IS NULL;
CREATE INDEX attempts_held_by_lease ON attempts(lease_until_ms) WHERE freed_ms IS NULL;
CREATE INDEX attempts_held_by_worker ON attempts(worker_id, cpu_millis, memory_bytes, disk_bytes)
    WHERE freed_ms IS NULL;
-- What a worker ran in a stretch of time.
CREATE INDEX attempts_released_by_worker ON attempts(worker_id, released_ms) WHERE released_ms IS NOT NULL;
CREATE INDEX attempts_held_by_repo ON attempts(tenant_id, repo_id, cpu_millis) WHERE freed_ms IS NULL;
CREATE INDEX attempts_log_unstamped ON attempts(released_ms)
    WHERE released_ms IS NOT NULL AND log_expires_ms IS NULL;
CREATE INDEX attempts_log_expiry ON attempts(log_expires_ms)
    WHERE log_expires_ms IS NOT NULL AND log_expired_ms IS NULL;
CREATE INDEX attempts_log_reapply ON attempts(tenant_id, id)
    WHERE log_expires_ms IS NOT NULL AND log_expired_ms IS NULL;
CREATE TRIGGER attempt_owner_insert BEFORE INSERT ON attempts BEGIN
    SELECT RAISE(ABORT, 'attempt ownership mismatch') WHERE NOT EXISTS(SELECT 1 FROM jobs WHERE id=NEW.job_id AND tenant_id=NEW.tenant_id);
END;
CREATE TRIGGER attempt_owner_update BEFORE UPDATE OF tenant_id, job_id ON attempts BEGIN
    SELECT RAISE(ABORT, 'attempt ownership mismatch') WHERE NOT EXISTS(SELECT 1 FROM jobs WHERE id=NEW.job_id AND tenant_id=NEW.tenant_id);
END;
CREATE TRIGGER usage_log_bytes AFTER UPDATE OF log_bytes ON attempts
    WHEN NEW.log_bytes != OLD.log_bytes BEGIN
    INSERT OR IGNORE INTO tenant_usage(tenant_id) VALUES(NEW.tenant_id);
    UPDATE tenant_usage SET log_bytes = log_bytes + (NEW.log_bytes - OLD.log_bytes)
        WHERE tenant_id = NEW.tenant_id;
    INSERT OR IGNORE INTO repo_usage(tenant_id, repo_id)
        SELECT NEW.tenant_id, NEW.repo_id WHERE NEW.repo_id IS NOT NULL;
    UPDATE repo_usage SET log_bytes = log_bytes + (NEW.log_bytes - OLD.log_bytes)
        WHERE tenant_id = NEW.tenant_id AND repo_id = NEW.repo_id;
END;
CREATE TRIGGER attempt_update BEFORE UPDATE ON attempts BEGIN
    SELECT RAISE(ABORT, 'attempt terms are immutable') WHERE
        NEW.id != OLD.id OR NEW.job_id != OLD.job_id OR NEW.fence != OLD.fence OR
        NEW.worker_id != OLD.worker_id OR NEW.cpu_millis != OLD.cpu_millis OR
        NEW.memory_bytes != OLD.memory_bytes OR NEW.disk_bytes != OLD.disk_bytes OR
        NEW.offered_ms != OLD.offered_ms OR
        (OLD.acked_ms IS NOT NULL AND NEW.acked_ms IS NOT OLD.acked_ms) OR
        (OLD.released_ms IS NOT NULL AND NEW.released_ms IS NOT OLD.released_ms) OR
        (OLD.freed_ms IS NOT NULL AND NEW.freed_ms IS NOT OLD.freed_ms) OR
        (OLD.released_ms IS NOT NULL AND NEW.failure_class IS NOT OLD.failure_class) OR
        (NEW.freed_ms IS NOT NULL AND NEW.released_ms IS NULL) OR
        (OLD.freed_ms IS NOT NULL AND NEW.lease_until_ms != OLD.lease_until_ms) OR
        (OLD.summary IS NOT NULL AND OLD.freed_ms IS NOT NULL AND NEW.summary IS NOT OLD.summary) OR
        NEW.log_state < OLD.log_state OR
        (OLD.log_expired_ms IS NOT NULL AND NEW.log_expired_ms IS NOT OLD.log_expired_ms);
END;

CREATE TABLE idempotency_keys(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    principal TEXT NOT NULL,
    route TEXT NOT NULL,
    key TEXT NOT NULL CHECK(length(key) BETWEEN 1 AND 64),
    fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 16),
    created_ms INTEGER NOT NULL,
    run_id BLOB NOT NULL REFERENCES runs(id),
    PRIMARY KEY(tenant_id, principal, route, key)
) WITHOUT ROWID;
CREATE INDEX idempotency_by_age ON idempotency_keys(created_ms);
CREATE TRIGGER idempotency_owner_insert BEFORE INSERT ON idempotency_keys BEGIN
    SELECT RAISE(ABORT, 'idempotency ownership mismatch') WHERE NOT EXISTS(SELECT 1 FROM runs WHERE id=NEW.run_id AND tenant_id=NEW.tenant_id);
END;
CREATE TRIGGER idempotency_owner_update BEFORE UPDATE OF tenant_id, run_id ON idempotency_keys BEGIN
    SELECT RAISE(ABORT, 'idempotency ownership mismatch') WHERE NOT EXISTS(SELECT 1 FROM runs WHERE id=NEW.run_id AND tenant_id=NEW.tenant_id);
END;

-- action 1 cancels a run, 2 cancels a job, 3 reruns a job. via 0 the host, 1 an API token, 2 a session, 3 an OAuth grant.
CREATE TABLE operation_audit(
    -- Counted per organization: a number they all shared would tell each how much the others do.
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    seq INTEGER NOT NULL CHECK(seq > 0),
    at_ms INTEGER NOT NULL,
    action INTEGER NOT NULL CHECK(action IN (1, 2, 3)),
    target BLOB NOT NULL CHECK(length(target) = 16),
    actor_user_id BLOB CHECK(actor_user_id IS NULL OR length(actor_user_id) = 16),
    via INTEGER NOT NULL CHECK(via IN (0, 1, 2, 3)),
    grant_id BLOB CHECK(grant_id IS NULL OR length(grant_id) = 16),
    client_id TEXT CHECK(client_id IS NULL OR length(client_id) BETWEEN 1 AND 64),
    CHECK((via = 3) = (grant_id IS NOT NULL)),
    CHECK((via = 0) = (actor_user_id IS NULL)),
    PRIMARY KEY(tenant_id, seq)
) WITHOUT ROWID;
CREATE TRIGGER operation_audit_immutable BEFORE UPDATE ON operation_audit BEGIN
    SELECT RAISE(ABORT, 'audit records are append-only');
END;
CREATE TRIGGER operation_audit_undeletable BEFORE DELETE ON operation_audit BEGIN
    SELECT RAISE(ABORT, 'audit records are append-only');
END;

CREATE TABLE test_outcomes(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    repo_id BLOB NOT NULL REFERENCES repos(id),
    attempt_id BLOB NOT NULL CHECK(length(attempt_id) = 16),
    sha TEXT NOT NULL,
    identity TEXT NOT NULL CHECK(length(identity) BETWEEN 1 AND 514),
    suite TEXT,
    name TEXT NOT NULL,
    status INTEGER NOT NULL CHECK(status IN (0, 1, 2)),
    at_ms INTEGER NOT NULL,
    PRIMARY KEY(attempt_id, identity)
) WITHOUT ROWID;
CREATE INDEX test_outcomes_by_repo ON test_outcomes(tenant_id, repo_id, at_ms);
CREATE INDEX test_outcomes_by_age ON test_outcomes(at_ms);
CREATE INDEX test_outcomes_by_test ON test_outcomes(tenant_id, repo_id, identity, sha, at_ms);

CREATE TABLE test_outcome_queue(
    attempt_id BLOB PRIMARY KEY NOT NULL CHECK(length(attempt_id) = 16),
    queued_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX test_outcome_queue_due ON test_outcome_queue(queued_ms);

-- Who put a job back to work, by the fence it had then: the next attempt a worker takes is that person's. Without a user it
-- was asked for on GitHub. An attempt with no row before it was made by the pipeline itself. state_code is how the job had ended with the attempt of that fence.
CREATE TABLE job_reruns(
    job_id BLOB NOT NULL REFERENCES jobs(id),
    fence INTEGER NOT NULL,
    state_code INTEGER NOT NULL,
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    user_id BLOB CHECK(length(user_id) = 16),
    PRIMARY KEY(job_id, fence)
) WITHOUT ROWID;

-- Why an attempt failed, as its log says it, written once when the log has been read. body is the answer's own JSON. It is
-- log text, so it goes when the log goes.
CREATE TABLE attempt_failures(
    run_id BLOB NOT NULL REFERENCES runs(id),
    attempt_id BLOB NOT NULL CHECK(length(attempt_id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    body TEXT NOT NULL CHECK(length(body) BETWEEN 2 AND 16384),
    PRIMARY KEY(run_id, attempt_id)
) WITHOUT ROWID;
CREATE TRIGGER attempt_failure_expired AFTER UPDATE OF log_expired_ms ON attempts
WHEN NEW.log_expired_ms IS NOT NULL AND OLD.log_expired_ms IS NULL BEGIN
    DELETE FROM attempt_failures
    WHERE attempt_id = NEW.id AND run_id = (SELECT run_id FROM jobs WHERE id = NEW.job_id);
END;

-- One row per repository, pipeline and past UTC day (days since 1970) with a finished run of the default branch.
CREATE TABLE repo_days(
    repo_id BLOB NOT NULL REFERENCES repos(id),
    pipeline TEXT NOT NULL,
    day INTEGER NOT NULL,
    median_ms INTEGER,
    passed INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    PRIMARY KEY(repo_id, pipeline, day)
) WITHOUT ROWID;
CREATE INDEX repo_days_by_day ON repo_days(day);

-- ==========
-- Check runs
-- ==========

-- The outbox of GitHub check runs: one row per check, holding the newest state GitHub should show.
CREATE TABLE check_publications(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    run_id BLOB REFERENCES runs(id),
    delivery_id BLOB REFERENCES webhook_deliveries(id),
    -- 'aggregate' for the stable required check, a job ID for a per-job one.
    scope TEXT NOT NULL CHECK(length(scope) BETWEEN 1 AND 64),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 255),
    head_sha TEXT NOT NULL CHECK(length(head_sha) = 40 OR length(head_sha) = 64),
    -- What a rerequest or a reconciliation scan finds the row by.
    external_id TEXT NOT NULL CHECK(length(external_id) BETWEEN 1 AND 128),
    status TEXT NOT NULL CHECK(status IN ('queued', 'in_progress', 'completed')),
    conclusion TEXT CHECK(conclusion IS NULL OR length(conclusion) BETWEEN 1 AND 32),
    title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 128),
    summary TEXT NOT NULL CHECK(length(summary) BETWEEN 1 AND 1024),
    -- The forge's own handle once a check run exists.
    check_run_id INTEGER CHECK(check_run_id IS NULL OR check_run_id > 0),
    -- Desired generation and the one actually delivered; a late publisher can never overwrite a newer state
    -- because its guarded write matches `seq`.
    seq INTEGER NOT NULL CHECK(seq >= 1),
    published_seq INTEGER NOT NULL DEFAULT 0 CHECK(published_seq >= 0 AND published_seq <= seq),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    next_attempt_ms INTEGER,
    -- 0 pending, 1 published at `seq`, 2 refused permanently (with `reason`).
    state INTEGER NOT NULL DEFAULT 0 CHECK(state IN (0, 1, 2)),
    reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 128),
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL,
    settled_ms INTEGER,
    check_suite_id INTEGER CHECK(check_suite_id>0),
    -- The generation whose create, or completion, was last sent. It is written first, so a run whose answer was lost is
    -- looked up instead of created twice.
    create_seq INTEGER,
    -- What the check says on GitHub of why no worker can run its waiting job. NULL: nothing yet, empty: taken back.
    waits TEXT CHECK(waits IS NULL OR length(waits) <= 1024),
    CHECK((conclusion IS NULL) = (status != 'completed')),
    CHECK((state = 0) = (settled_ms IS NULL)),
    CHECK((run_id IS NULL) != (delivery_id IS NULL)),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX check_publications_run ON check_publications(run_id, scope) WHERE run_id IS NOT NULL;
CREATE UNIQUE INDEX check_publications_delivery ON check_publications(delivery_id)
    WHERE delivery_id IS NOT NULL;
CREATE INDEX check_publications_due ON check_publications(next_attempt_ms) WHERE state = 0;
CREATE INDEX check_publications_pending ON check_publications(tenant_id, repo_id, updated_ms) WHERE state = 0;
CREATE INDEX check_publications_refused ON check_publications(tenant_id, repo_id, settled_ms) WHERE state = 2;
CREATE INDEX check_publications_settled ON check_publications(tenant_id, repo_id, settled_ms) WHERE state = 1;
CREATE INDEX check_publications_waits ON check_publications(tenant_id)
    WHERE state = 1 AND status = 'queued' AND waits != '';
CREATE INDEX check_publications_head ON check_publications(repo_id, head_sha) WHERE run_id IS NOT NULL;
CREATE TRIGGER check_identity_immutable BEFORE UPDATE ON check_publications
WHEN NEW.id != OLD.id OR NEW.tenant_id != OLD.tenant_id OR NEW.repo_id != OLD.repo_id
  OR NEW.run_id IS NOT OLD.run_id OR NEW.delivery_id IS NOT OLD.delivery_id
  OR NEW.scope != OLD.scope OR NEW.name != OLD.name OR NEW.head_sha != OLD.head_sha
  OR NEW.external_id != OLD.external_id OR NEW.created_ms != OLD.created_ms
BEGIN
    SELECT RAISE(ABORT, 'check identity is immutable');
END;
CREATE TRIGGER check_owner_insert BEFORE INSERT ON check_publications BEGIN
    SELECT RAISE(ABORT, 'check ownership mismatch') WHERE NEW.run_id IS NOT NULL
      AND NOT EXISTS(SELECT 1 FROM runs r
        WHERE r.id = NEW.run_id AND r.tenant_id = NEW.tenant_id AND r.repo_id = NEW.repo_id);
    SELECT RAISE(ABORT, 'check ownership mismatch') WHERE NEW.delivery_id IS NOT NULL
      AND NOT EXISTS(SELECT 1 FROM webhook_deliveries d
        WHERE d.id = NEW.delivery_id AND d.tenant_id = NEW.tenant_id AND d.repo_id = NEW.repo_id);
END;

-- What the checks of other Apps say of a commit, shown beside a run of it. seen_ms is when the commit was first heard
-- of. kept: it has a run, and stays while the repository has room.
CREATE TABLE github_checks(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    head_sha TEXT NOT NULL CHECK(length(head_sha) IN (40, 64)),
    suite_id INTEGER NOT NULL CHECK(suite_id > 0),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 255),
    check_id INTEGER NOT NULL CHECK(check_id > 0),
    app TEXT NOT NULL CHECK(length(app) BETWEEN 1 AND 100),
    status TEXT NOT NULL CHECK(status IN ('queued', 'in_progress', 'completed')),
    conclusion TEXT CHECK(conclusion IS NULL OR length(conclusion) BETWEEN 1 AND 32),
    started_ms INTEGER,
    completed_ms INTEGER,
    url TEXT CHECK(url IS NULL OR (length(url) <= 1024 AND url LIKE 'https://%')),
    seen_ms INTEGER NOT NULL,
    kept INTEGER NOT NULL DEFAULT 0 CHECK(kept IN (0, 1)),
    CHECK((conclusion IS NULL) = (status != 'completed')),
    PRIMARY KEY(tenant_id, repo_id, head_sha, suite_id, name),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE INDEX github_checks_by_age ON github_checks(tenant_id, repo_id, seen_ms);
CREATE INDEX github_checks_waiting ON github_checks(seen_ms) WHERE kept = 0;

-- =======
-- Workers
-- =======

-- kind 0 belongs to one tenant, 1 is shared and serves the tenants it is granted to.
CREATE TABLE pools(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 64),
    kind INTEGER NOT NULL CHECK(kind IN (0, 1)),
    owner_tenant_id BLOB REFERENCES tenants(id),
    created_ms INTEGER NOT NULL,
    CHECK((kind = 0 AND owner_tenant_id IS NOT NULL) OR (kind = 1 AND owner_tenant_id IS NULL))
) WITHOUT ROWID;
CREATE INDEX pools_by_owner ON pools(owner_tenant_id) WHERE kind = 0;
CREATE TRIGGER pool_update BEFORE UPDATE OF id, name, kind, owner_tenant_id ON pools BEGIN
    SELECT RAISE(ABORT, 'pool identity is immutable');
END;

CREATE TABLE pool_grants(
    pool_id BLOB NOT NULL REFERENCES pools(id),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    granted_by BLOB REFERENCES users(id),
    granted_ms INTEGER NOT NULL,
    -- What of each worker of the pool the organization has for itself. Without it, it competes for all of them.
    share_cpu_millis INTEGER CHECK(share_cpu_millis > 0),
    share_memory_bytes INTEGER CHECK(share_memory_bytes > 0),
    share_disk_bytes INTEGER CHECK(share_disk_bytes > 0),
    PRIMARY KEY(pool_id, tenant_id),
    CHECK((share_cpu_millis IS NULL) = (share_memory_bytes IS NULL)
      AND (share_cpu_millis IS NULL) = (share_disk_bytes IS NULL))
) WITHOUT ROWID;
CREATE INDEX pool_grants_by_tenant ON pool_grants(tenant_id);
CREATE TRIGGER pool_grant_insert BEFORE INSERT ON pool_grants BEGIN
    SELECT RAISE(ABORT, 'only a shared pool takes grants') WHERE NOT EXISTS(
        SELECT 1 FROM pools WHERE id = NEW.pool_id AND kind = 1);
END;
CREATE TRIGGER pool_grant_update BEFORE UPDATE ON pool_grants BEGIN
    SELECT RAISE(ABORT, 'a pool grant is added or removed, never edited');
END;

CREATE TABLE worker_enrollments(
    token_digest BLOB PRIMARY KEY NOT NULL CHECK(length(token_digest) = 32),
    id BLOB NOT NULL UNIQUE CHECK(length(id) = 16),
    pool_id BLOB NOT NULL REFERENCES pools(id),
    created_by BLOB REFERENCES users(id),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK(expires_ms > created_ms),
    redeemed_ms INTEGER,
    redeemed_worker BLOB REFERENCES workers(id),
    revoked_ms INTEGER,
    cpu_ceiling_millis INTEGER CHECK(cpu_ceiling_millis IS NULL OR cpu_ceiling_millis > 0),
    memory_ceiling_bytes INTEGER CHECK(memory_ceiling_bytes IS NULL OR memory_ceiling_bytes > 0),
    disk_ceiling_bytes INTEGER CHECK(disk_ceiling_bytes IS NULL OR disk_ceiling_bytes > 0),
    priority INTEGER NOT NULL DEFAULT 0 CHECK(priority BETWEEN -100 AND 100),
    exposed INTEGER NOT NULL DEFAULT 0 CHECK(exposed IN (0, 1)),
    CHECK((redeemed_ms IS NULL) = (redeemed_worker IS NULL))
) WITHOUT ROWID;
CREATE TRIGGER worker_enrollment_update BEFORE UPDATE ON worker_enrollments BEGIN
    SELECT RAISE(ABORT, 'enrollment terms are immutable') WHERE
        NEW.token_digest != OLD.token_digest OR NEW.id != OLD.id OR
        NEW.pool_id != OLD.pool_id OR NEW.created_ms != OLD.created_ms OR
        NEW.expires_ms != OLD.expires_ms OR
        NEW.cpu_ceiling_millis IS NOT OLD.cpu_ceiling_millis OR
        NEW.memory_ceiling_bytes IS NOT OLD.memory_ceiling_bytes OR
        NEW.disk_ceiling_bytes IS NOT OLD.disk_ceiling_bytes OR
        NEW.priority != OLD.priority OR
        NEW.exposed != OLD.exposed OR
        (OLD.redeemed_ms IS NOT NULL AND NEW.redeemed_ms IS NULL) OR
        (OLD.revoked_ms IS NOT NULL AND NEW.revoked_ms IS NULL);
END;

-- Refused enrollments per window and peer: the audit trail records the first few and counts the rest.
CREATE TABLE worker_enrollment_refusals(
    window_ms INTEGER NOT NULL,
    peer BLOB NOT NULL CHECK(length(peer) = 16),
    recorded INTEGER NOT NULL DEFAULT 0 CHECK(recorded >= 0),
    suppressed INTEGER NOT NULL DEFAULT 0 CHECK(suppressed >= 0),
    summarized INTEGER NOT NULL DEFAULT 0 CHECK(summarized IN (0, 1)),
    PRIMARY KEY(window_ms, peer)
) WITHOUT ROWID;
CREATE INDEX worker_enrollment_refusals_unsummarized ON worker_enrollment_refusals(window_ms)
    WHERE suppressed > 0 AND summarized = 0;

-- The certificate is made on the worker; only its fingerprint is known here. cpu_millis, memory_bytes and disk_bytes are
-- what placement may use: the reported size under the ceilings of the enrollment. faults counts the jobs in a row that the
-- worker lost and another one ran, fault_ms and fault_tenant say when the last was lost and whose it was, and
-- held_off_until_ms is set while the worker has to prove itself. On an exposed worker other people can get root.
CREATE TABLE workers(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    pool_id BLOB NOT NULL REFERENCES pools(id),
    fingerprint BLOB NOT NULL UNIQUE CHECK(length(fingerprint) = 32),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
    arch TEXT NOT NULL CHECK(arch IN ('x86_64', 'aarch64')),
    capabilities INTEGER NOT NULL CHECK(capabilities >= 0),
    protocol INTEGER NOT NULL CHECK(protocol >= 1),
    enrolled_ms INTEGER NOT NULL,
    last_seen_ms INTEGER,
    revoked_ms INTEGER,
    cpu_millis INTEGER NOT NULL DEFAULT 0 CHECK(cpu_millis >= 0),
    memory_bytes INTEGER NOT NULL DEFAULT 0 CHECK(memory_bytes >= 0),
    disk_bytes INTEGER NOT NULL DEFAULT 0 CHECK(disk_bytes >= 0),
    labels BLOB NOT NULL DEFAULT X'',
    host_id BLOB,
    drain_ms INTEGER,
    avail_images BLOB NOT NULL DEFAULT X'',
    cache_bytes INTEGER NOT NULL DEFAULT 0,
    load_ns INTEGER NOT NULL DEFAULT 0,
    software TEXT CHECK(software IS NULL OR length(software) BETWEEN 1 AND 128),
    cpu_ceiling_millis INTEGER CHECK(cpu_ceiling_millis IS NULL OR cpu_ceiling_millis > 0),
    memory_ceiling_bytes INTEGER CHECK(memory_ceiling_bytes IS NULL OR memory_ceiling_bytes > 0),
    disk_ceiling_bytes INTEGER CHECK(disk_ceiling_bytes IS NULL OR disk_ceiling_bytes > 0),
    priority INTEGER NOT NULL DEFAULT 0 CHECK(priority BETWEEN -100 AND 100),
    uninstall_ms INTEGER,
    reported_cpu_millis INTEGER NOT NULL DEFAULT 0 CHECK(reported_cpu_millis >= 0),
    reported_memory_bytes INTEGER NOT NULL DEFAULT 0 CHECK(reported_memory_bytes >= 0),
    reported_disk_bytes INTEGER NOT NULL DEFAULT 0 CHECK(reported_disk_bytes >= 0),
    faults INTEGER NOT NULL DEFAULT 0 CHECK(faults >= 0),
    fault_ms INTEGER,
    fault_tenant BLOB CHECK(fault_tenant IS NULL OR length(fault_tenant) = 16),
    held_off_until_ms INTEGER,
    exposed INTEGER NOT NULL DEFAULT 0 CHECK(exposed IN (0, 1))
) WITHOUT ROWID;
CREATE INDEX workers_exposed ON workers(id) WHERE exposed = 1 AND revoked_ms IS NULL;
CREATE INDEX workers_by_pool ON workers(pool_id) WHERE revoked_ms IS NULL;
CREATE INDEX workers_host ON workers(host_id) WHERE host_id IS NOT NULL;
CREATE INDEX workers_revoked ON workers(revoked_ms) WHERE revoked_ms IS NOT NULL;
CREATE INDEX workers_uninstalling ON workers(uninstall_ms)
    WHERE uninstall_ms IS NOT NULL AND revoked_ms IS NULL;
CREATE TRIGGER worker_update BEFORE UPDATE ON workers BEGIN
    SELECT RAISE(ABORT, 'worker identity is immutable') WHERE
        NEW.id != OLD.id OR NEW.pool_id != OLD.pool_id OR
        NEW.fingerprint != OLD.fingerprint OR NEW.enrolled_ms != OLD.enrolled_ms OR
        (OLD.revoked_ms IS NOT NULL AND NEW.revoked_ms IS NULL) OR
        (OLD.uninstall_ms IS NOT NULL AND NEW.uninstall_ms IS NOT OLD.uninstall_ms);
END;
CREATE TRIGGER class_usage_worker_cache AFTER UPDATE OF cache_bytes, revoked_ms ON workers
    WHEN (CASE WHEN OLD.revoked_ms IS NULL THEN MAX(OLD.cache_bytes, 0) ELSE 0 END)
        != (CASE WHEN NEW.revoked_ms IS NULL THEN MAX(NEW.cache_bytes, 0) ELSE 0 END)
        AND EXISTS(SELECT 1 FROM pools WHERE id = NEW.pool_id AND kind = 0) BEGIN
    INSERT OR IGNORE INTO tenant_usage(tenant_id)
        SELECT owner_tenant_id FROM pools WHERE id = NEW.pool_id;
    UPDATE tenant_usage SET worker_cache_bytes = worker_cache_bytes
        + (CASE WHEN NEW.revoked_ms IS NULL THEN MAX(NEW.cache_bytes, 0) ELSE 0 END)
        - (CASE WHEN OLD.revoked_ms IS NULL THEN MAX(OLD.cache_bytes, 0) ELSE 0 END)
    WHERE tenant_id = (SELECT owner_tenant_id FROM pools WHERE id = NEW.pool_id);
END;

-- A check that says what no worker has is looked at again when the workers its job could run on change, and is sent
-- again only when the words are no longer true. Disk counts from the first report only: it is measured with every
-- heartbeat. The limit bounds one write; the next change of a worker reaches the rest.
CREATE TRIGGER check_waits_worker_added AFTER INSERT ON workers BEGIN
    UPDATE check_publications SET seq = seq + 1, state = 0, attempts = 0, next_attempt_ms = NULL, settled_ms = NULL,
        updated_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
    WHERE id IN (SELECT id FROM check_publications
        WHERE tenant_id IN (SELECT owner_tenant_id FROM pools WHERE id = NEW.pool_id AND kind = 0
            UNION ALL SELECT tenant_id FROM pool_grants WHERE pool_id = NEW.pool_id)
          AND state = 1 AND status = 'queued' AND waits != ''
        LIMIT 500);
END;
CREATE TRIGGER check_waits_worker_changed
AFTER UPDATE OF labels, capabilities, cpu_millis, memory_bytes, disk_bytes ON workers
WHEN NEW.revoked_ms IS NULL AND (NEW.labels != OLD.labels OR NEW.capabilities != OLD.capabilities
    OR NEW.cpu_millis > OLD.cpu_millis OR NEW.memory_bytes > OLD.memory_bytes
    OR (OLD.disk_bytes = 0 AND NEW.disk_bytes > 0)) BEGIN
    UPDATE check_publications SET seq = seq + 1, state = 0, attempts = 0, next_attempt_ms = NULL, settled_ms = NULL,
        updated_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
    WHERE id IN (SELECT id FROM check_publications
        WHERE tenant_id IN (SELECT owner_tenant_id FROM pools WHERE id = NEW.pool_id AND kind = 0
            UNION ALL SELECT tenant_id FROM pool_grants WHERE pool_id = NEW.pool_id)
          AND state = 1 AND status = 'queued' AND waits != ''
        LIMIT 500);
END;
CREATE TRIGGER check_waits_pool_granted AFTER INSERT ON pool_grants BEGIN
    UPDATE check_publications SET seq = seq + 1, state = 0, attempts = 0, next_attempt_ms = NULL, settled_ms = NULL,
        updated_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
    WHERE id IN (SELECT id FROM check_publications
        WHERE tenant_id IN (NEW.tenant_id)
          AND state = 1 AND status = 'queued' AND waits != ''
        LIMIT 500);
END;

-- Addresses workers connected from before, which keep a place when the listener is flooded.
CREATE TABLE link_known_sources(
    source BLOB PRIMARY KEY NOT NULL CHECK(length(source) = 16),
    seen_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX link_known_sources_by_seen ON link_known_sources(seen_ms);

-- =============================================================
-- Runner mode: GitHub Actions jobs on this deployment's workers
-- =============================================================

-- state_code 0 queued, 1 in progress, 2 completed, as GitHub reported it.
CREATE TABLE runner_jobs(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    job_id INTEGER NOT NULL CHECK(job_id > 0),
    run_id INTEGER NOT NULL CHECK(run_id > 0),
    class TEXT NOT NULL CHECK(length(class) BETWEEN 1 AND 40),
    state_code INTEGER NOT NULL CHECK(state_code BETWEEN 0 AND 2),
    runner TEXT CHECK(runner IS NULL OR length(runner) BETWEEN 1 AND 128),
    conclusion TEXT CHECK(conclusion IS NULL OR length(conclusion) BETWEEN 1 AND 32),
    queued_ms INTEGER NOT NULL,
    started_ms INTEGER,
    completed_ms INTEGER,
    CHECK(started_ms IS NULL OR started_ms >= queued_ms),
    CHECK((state_code = 2) = (completed_ms IS NOT NULL)),
    CHECK(completed_ms IS NULL OR completed_ms >= queued_ms),
    PRIMARY KEY(tenant_id, repo_id, job_id),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE INDEX runner_jobs_queued ON runner_jobs(tenant_id, repo_id, class) WHERE state_code = 0;
CREATE TRIGGER runner_job_identity BEFORE UPDATE ON runner_jobs
WHEN NEW.tenant_id != OLD.tenant_id OR NEW.repo_id != OLD.repo_id
  OR NEW.job_id != OLD.job_id OR NEW.run_id != OLD.run_id
  OR NEW.class != OLD.class OR NEW.queued_ms != OLD.queued_ms
  OR NEW.state_code < OLD.state_code
BEGIN
    SELECT RAISE(ABORT, 'runner job identity is immutable');
END;

-- A worker's capacity for one ephemeral runner. The lease is over once it has a reason, and holds its capacity until
-- the worker says nothing of the sandbox is left (released_ms).
CREATE TABLE runner_leases(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    -- The label set this lease satisfies, exactly as `runner_jobs.class` spells it.
    class TEXT NOT NULL CHECK(length(class) BETWEEN 1 AND 40),
    pool_id BLOB NOT NULL CHECK(length(pool_id) = 16),
    worker_id BLOB NOT NULL CHECK(length(worker_id) = 16),
    -- 0 offered, 1 accepted (the worker holds it), 2 released (nothing holds anything).
    state_code INTEGER NOT NULL CHECK(state_code BETWEEN 0 AND 2),
    -- What the worker's capacity holds while the lease is live, from the class.
    cpu_millis INTEGER NOT NULL CHECK(cpu_millis >= 0),
    memory_bytes INTEGER NOT NULL CHECK(memory_bytes >= 0),
    -- The name GitHub knows this runner by, unique per tenant while a lease is live, so the `in_progress` delivery
    -- that states it can be matched to exactly one lease.
    runner_name TEXT NOT NULL CHECK(length(runner_name) BETWEEN 1 AND 128),
    -- GitHub's own runner id, from generate-jitconfig; what de-registration names.
    runner_id INTEGER CHECK(runner_id IS NULL OR runner_id > 0),
    -- The GitHub job this runner took, once an `in_progress` delivery names it.
    job_id INTEGER CHECK(job_id IS NULL OR job_id > 0),
    -- When GitHub was asked for this runner, written before the request, so an answer that never came is known.
    asked_ms INTEGER,
    offered_ms INTEGER NOT NULL,
    -- The longest the runner may live. It is never extended.
    ends_ms INTEGER NOT NULL,
    accepted_ms INTEGER,
    released_ms INTEGER,
    -- Why it ended: a constant of `runner_lease.rs`.
    reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 32),
    -- When the runner was no longer registered at GitHub.
    deleted_ms INTEGER,
    CHECK((state_code = 2) = (released_ms IS NOT NULL)),
    CHECK(accepted_ms IS NULL OR accepted_ms >= offered_ms),
    CHECK(ends_ms >= offered_ms),
    CHECK(asked_ms IS NULL OR asked_ms >= offered_ms),
    CHECK(released_ms IS NULL OR released_ms >= offered_ms)
) WITHOUT ROWID;
CREATE INDEX runner_leases_held ON runner_leases(worker_id) WHERE released_ms IS NULL;
CREATE INDEX runner_leases_live ON runner_leases(tenant_id, repo_id, class) WHERE released_ms IS NULL;
CREATE UNIQUE INDEX runner_leases_name ON runner_leases(tenant_id, runner_name) WHERE released_ms IS NULL;
CREATE INDEX runner_leases_job ON runner_leases(tenant_id, job_id) WHERE job_id IS NOT NULL;
CREATE INDEX runner_leases_registered ON runner_leases(offered_ms)
    WHERE runner_id IS NOT NULL AND deleted_ms IS NULL;
CREATE INDEX runner_leases_idle ON runner_leases(asked_ms) WHERE released_ms IS NULL AND job_id IS NULL;
CREATE TRIGGER runner_lease_identity BEFORE UPDATE ON runner_leases
WHEN NEW.id != OLD.id OR NEW.tenant_id != OLD.tenant_id OR NEW.repo_id != OLD.repo_id
  OR NEW.class != OLD.class OR NEW.pool_id != OLD.pool_id OR NEW.worker_id != OLD.worker_id
  OR NEW.runner_name != OLD.runner_name
  OR NEW.cpu_millis != OLD.cpu_millis OR NEW.memory_bytes != OLD.memory_bytes
  OR NEW.offered_ms != OLD.offered_ms OR NEW.state_code < OLD.state_code
  OR (OLD.released_ms IS NOT NULL AND NEW.released_ms IS NOT OLD.released_ms)
BEGIN
    SELECT RAISE(ABORT, 'runner lease identity is immutable');
END;
CREATE TRIGGER runner_lease_binding BEFORE UPDATE ON runner_leases
WHEN (OLD.runner_id IS NOT NULL AND NEW.runner_id IS NOT OLD.runner_id)
  OR (OLD.job_id IS NOT NULL AND NEW.job_id IS NOT OLD.job_id)
  OR (OLD.deleted_ms IS NOT NULL AND NEW.deleted_ms IS NOT OLD.deleted_ms)
BEGIN
    SELECT RAISE(ABORT, 'a runner lease is bound once');
END;
CREATE TRIGGER runner_lease_owner BEFORE INSERT ON runner_leases BEGIN
    SELECT RAISE(ABORT, 'runner lease ownership mismatch') WHERE NOT EXISTS(
        SELECT 1 FROM repos r WHERE r.id = NEW.repo_id AND r.tenant_id = NEW.tenant_id);
    SELECT RAISE(ABORT, 'runner lease pool mismatch') WHERE NOT EXISTS(
        SELECT 1 FROM pools p WHERE p.id = NEW.pool_id AND (
            p.owner_tenant_id = NEW.tenant_id
            OR EXISTS(SELECT 1 FROM pool_grants g
                      WHERE g.pool_id = p.id AND g.tenant_id = NEW.tenant_id)));
END;

-- =======
-- Secrets
-- =======

CREATE TABLE secrets(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    scope_repo_id BLOB,
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
    current_version INTEGER NOT NULL DEFAULT 0 CHECK(current_version >= 0),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    -- One of an organization that every job of every repository gets when it names it, also of repositories added later.
    -- It has no rows in secret_repo_allow and secret_bindings then.
    all_repos INTEGER NOT NULL DEFAULT 0 CHECK(all_repos IN (0,1) AND (all_repos=0 OR scope_repo_id IS NULL)),
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL,
    FOREIGN KEY(tenant_id, scope_repo_id) REFERENCES repos(tenant_id,id),
    CHECK(scope_repo_id IS NULL OR length(scope_repo_id)=16)
) WITHOUT ROWID;
CREATE UNIQUE INDEX secrets_tenant_name ON secrets(tenant_id,name) WHERE scope_repo_id IS NULL;
CREATE UNIQUE INDEX secrets_repo_name ON secrets(scope_repo_id,name) WHERE scope_repo_id IS NOT NULL;
CREATE TRIGGER secrets_identity BEFORE UPDATE OF id,tenant_id,scope_repo_id,name ON secrets BEGIN
    SELECT RAISE(ABORT,'secret identity is immutable');
END;
CREATE TRIGGER secrets_no_delete BEFORE DELETE ON secrets BEGIN
    SELECT RAISE(ABORT,'secret identities are retained');
END;
CREATE TRIGGER secrets_version_forward BEFORE UPDATE OF current_version, active ON secrets
WHEN NEW.current_version < OLD.current_version
    OR (NEW.active > OLD.active AND NEW.current_version = OLD.current_version) BEGIN
    SELECT RAISE(ABORT, 'secret versions only move forward');
END;

-- sealed is a value of `sentinel_auth::sealed`, readable only with the master key. A revoked version keeps its row and
-- loses its ciphertext: 46 bytes of zeroes behind the version byte.
CREATE TABLE secret_versions(
    secret_id BLOB NOT NULL REFERENCES secrets(id),
    version INTEGER NOT NULL CHECK(version > 0),
    sealed BLOB NOT NULL CHECK(length(sealed) BETWEEN 46 AND 65581 AND substr(sealed,1,1)=x'01'),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY(secret_id,version)
) WITHOUT ROWID;
CREATE TRIGGER secret_version_no_delete BEFORE DELETE ON secret_versions BEGIN
    SELECT RAISE(ABORT,'secret versions are retained');
END;
CREATE TRIGGER secret_version_immutable BEFORE UPDATE OF secret_id,version,created_ms ON secret_versions BEGIN
    SELECT RAISE(ABORT,'secret version is immutable');
END;
CREATE TRIGGER secret_version_revoke BEFORE UPDATE OF revoked ON secret_versions BEGIN
    SELECT RAISE(ABORT, 'secret revocation is final') WHERE NEW.revoked < OLD.revoked;
    SELECT RAISE(ABORT, 'revocation destroys the secret value') WHERE NEW.revoked = 1 AND
        NEW.sealed != x'01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000';
END;
CREATE TRIGGER secret_version_reseal BEFORE UPDATE OF sealed ON secret_versions
WHEN NEW.revoked = 0 AND NOT (substr(OLD.sealed,1,1)=x'01' AND substr(NEW.sealed,1,1)=x'01'
          AND substr(NEW.sealed,2,4) > substr(OLD.sealed,2,4)) BEGIN
    SELECT RAISE(ABORT, 'secret version is immutable');
END;
CREATE TRIGGER secret_version_destroyed BEFORE UPDATE OF sealed ON secret_versions
WHEN NEW.revoked = 1 AND NEW.sealed != x'01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000' BEGIN
    SELECT RAISE(ABORT, 'secret version is destroyed');
END;

CREATE TABLE secret_repo_allow(
    secret_id BLOB NOT NULL REFERENCES secrets(id),
    tenant_id BLOB NOT NULL,
    repo_id BLOB NOT NULL,
    granted_ms INTEGER NOT NULL,
    PRIMARY KEY(secret_id,repo_id),
    FOREIGN KEY(tenant_id,repo_id) REFERENCES repos(tenant_id,id)
) WITHOUT ROWID;
CREATE TRIGGER secret_allow_owner BEFORE INSERT ON secret_repo_allow BEGIN
    SELECT RAISE(ABORT,'secret allowlist owner mismatch') WHERE NOT EXISTS(
        SELECT 1 FROM secrets WHERE id=NEW.secret_id AND tenant_id=NEW.tenant_id AND scope_repo_id IS NULL);
END;
CREATE TRIGGER secret_allow_immutable BEFORE UPDATE ON secret_repo_allow BEGIN
    SELECT RAISE(ABORT,'replace secret allowlist entry instead of updating it');
END;

CREATE TABLE secret_bindings(
    tenant_id BLOB NOT NULL,
    repo_id BLOB NOT NULL,
    job TEXT NOT NULL CHECK(length(job)<=64),
    step TEXT NOT NULL CHECK(length(step)<=64),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
    secret_id BLOB NOT NULL REFERENCES secrets(id),
    override_tenant INTEGER NOT NULL DEFAULT 0 CHECK(override_tenant IN (0,1)),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY(repo_id,job,step,name),
    FOREIGN KEY(tenant_id,repo_id) REFERENCES repos(tenant_id,id),
    CHECK(job!='' OR step='')
) WITHOUT ROWID;
CREATE INDEX secret_bindings_by_secret ON secret_bindings(secret_id);
CREATE TRIGGER secret_binding_owner BEFORE INSERT ON secret_bindings BEGIN
    SELECT RAISE(ABORT,'secret binding owner mismatch') WHERE NOT EXISTS(
        SELECT 1 FROM secrets s WHERE s.id=NEW.secret_id AND s.tenant_id=NEW.tenant_id
        AND (s.scope_repo_id=NEW.repo_id OR (s.scope_repo_id IS NULL AND EXISTS(
            SELECT 1 FROM secret_repo_allow a WHERE a.secret_id=s.id AND a.repo_id=NEW.repo_id))));
END;
CREATE TRIGGER secret_binding_owner_update BEFORE UPDATE ON secret_bindings BEGIN
    SELECT RAISE(ABORT,'replace secret binding instead of updating it');
END;

CREATE TABLE secret_idempotency(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    principal TEXT NOT NULL,
    route TEXT NOT NULL,
    key TEXT NOT NULL CHECK(length(key) BETWEEN 1 AND 64),
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=16),
    created_ms INTEGER NOT NULL,
    response_json BLOB NOT NULL CHECK(length(response_json) BETWEEN 2 AND 65536),
    PRIMARY KEY(tenant_id,principal,route,key)
) WITHOUT ROWID;
CREATE INDEX secret_idempotency_by_age ON secret_idempotency(created_ms);

-- The GitHub tokens of jobs that are still good. A row leaves when its token is revoked or has expired. It has no foreign
-- key to its attempt: a token outlives the row of an attempt that is deleted.
CREATE TABLE job_tokens(
    seq INTEGER PRIMARY KEY,
    attempt_id BLOB NOT NULL CHECK(length(attempt_id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    app_id BLOB NOT NULL CHECK(length(app_id) = 16),
    sealed BLOB NOT NULL CHECK(length(sealed) BETWEEN 1 AND 8192),
    expires_ms INTEGER NOT NULL,
    retry_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE secret_audit(
    seq INTEGER PRIMARY KEY,
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    repo_id BLOB,
    secret_id BLOB REFERENCES secrets(id),
    name TEXT CHECK(name IS NULL OR length(name) BETWEEN 1 AND 64),
    version INTEGER NOT NULL CHECK(version>=0),
    actor BLOB REFERENCES users(id),
    attempt_id BLOB,
    step TEXT CHECK(step IS NULL OR length(step)<=64),
    action TEXT NOT NULL CHECK(action IN ('create','rotate','delete','allow','deny','allow-all','allow-chosen','bind','unbind','revoke','use')),
    result TEXT NOT NULL CHECK(result IN ('ok','denied','missing')),
    at_ms INTEGER NOT NULL,
    FOREIGN KEY(tenant_id,repo_id) REFERENCES repos(tenant_id,id),
    CHECK(secret_id IS NOT NULL OR (action='use' AND result!='ok' AND name IS NOT NULL))
);
CREATE INDEX secret_audit_by_secret ON secret_audit(secret_id,seq);
CREATE INDEX secret_audit_set ON secret_audit(secret_id,version) WHERE action IN ('create','rotate');
CREATE INDEX secret_audit_used ON secret_audit(secret_id,at_ms) WHERE action='use' AND result='ok';
CREATE TRIGGER secret_audit_immutable BEFORE UPDATE ON secret_audit BEGIN
    SELECT RAISE(ABORT,'secret audit is append-only');
END;
CREATE TRIGGER secret_audit_undeletable BEFORE DELETE ON secret_audit BEGIN
    SELECT RAISE(ABORT,'secret audit is append-only');
END;

-- =====================================
-- Objects, artifacts and storage limits
-- =====================================

-- A row is what makes a stored file reachable: it commits after the file is durable. Deduplicated within a tenant,
-- never across.
CREATE TABLE objects(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    len INTEGER NOT NULL CHECK(len >= 0),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, digest)
) WITHOUT ROWID;
CREATE TRIGGER tenant_usage_object_ins AFTER INSERT ON objects BEGIN
    INSERT INTO tenant_usage(tenant_id, bytes) VALUES(NEW.tenant_id, NEW.len)
    ON CONFLICT(tenant_id) DO UPDATE SET bytes = bytes + NEW.len;
END;
CREATE TRIGGER tenant_usage_object_del AFTER DELETE ON objects BEGIN
    UPDATE tenant_usage SET bytes = bytes - OLD.len
    WHERE tenant_id = OLD.tenant_id;
END;
CREATE TRIGGER object_unreferenced_new AFTER INSERT ON objects BEGIN
    INSERT OR IGNORE INTO object_unreferenced(tenant_id, digest, created_ms)
    SELECT NEW.tenant_id, NEW.digest, NEW.created_ms
    WHERE NOT EXISTS(SELECT 1 FROM manifest_refs r
                     WHERE r.tenant_id = NEW.tenant_id AND r.digest = NEW.digest);
END;
CREATE TRIGGER class_usage_object_ins AFTER INSERT ON objects BEGIN
    INSERT INTO tenant_usage(tenant_id, artifact_bytes, upload_bytes) VALUES(
        NEW.tenant_id,
        CASE WHEN EXISTS(SELECT 1 FROM manifest_refs WHERE tenant_id = NEW.tenant_id AND digest = NEW.digest)
            THEN NEW.len ELSE 0 END,
        CASE WHEN EXISTS(SELECT 1 FROM manifest_refs WHERE tenant_id = NEW.tenant_id AND digest = NEW.digest)
            THEN 0 ELSE NEW.len END)
    ON CONFLICT(tenant_id) DO UPDATE SET
        artifact_bytes = artifact_bytes + excluded.artifact_bytes,
        upload_bytes = upload_bytes + excluded.upload_bytes;
END;
CREATE TRIGGER class_usage_object_del AFTER DELETE ON objects BEGIN
    UPDATE tenant_usage SET
        artifact_bytes = artifact_bytes - CASE WHEN EXISTS(
            SELECT 1 FROM manifest_refs WHERE tenant_id = OLD.tenant_id AND digest = OLD.digest)
            THEN OLD.len ELSE 0 END,
        upload_bytes = upload_bytes - CASE WHEN EXISTS(
            SELECT 1 FROM manifest_refs WHERE tenant_id = OLD.tenant_id AND digest = OLD.digest)
            THEN 0 ELSE OLD.len END
    WHERE tenant_id = OLD.tenant_id;
END;
CREATE TRIGGER objects_immutable_update BEFORE UPDATE ON objects BEGIN
    SELECT RAISE(ABORT, 'objects are immutable');
END;

-- A named, versioned list of objects. payload_len is the sum of their sizes.
CREATE TABLE manifests(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    kind INTEGER NOT NULL,
    name BLOB NOT NULL CHECK(length(name) BETWEEN 1 AND 255),
    version INTEGER NOT NULL CHECK(version > 0),
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    entries INTEGER NOT NULL CHECK(entries >= 0),
    payload_len INTEGER NOT NULL CHECK(payload_len >= 0),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, kind, name, version)
) WITHOUT ROWID;
CREATE TRIGGER manifests_immutable_update BEFORE UPDATE ON manifests BEGIN
    SELECT RAISE(ABORT, 'manifests are immutable');
END;

CREATE TABLE manifest_refs(
    tenant_id BLOB NOT NULL,
    kind INTEGER NOT NULL,
    name BLOB NOT NULL,
    version INTEGER NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    PRIMARY KEY(tenant_id, kind, name, version, digest),
    FOREIGN KEY(tenant_id, kind, name, version) REFERENCES manifests(tenant_id, kind, name, version) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX manifest_refs_object ON manifest_refs(tenant_id, digest);
CREATE TRIGGER object_unreferenced_ref AFTER INSERT ON manifest_refs BEGIN
    DELETE FROM object_unreferenced
    WHERE tenant_id = NEW.tenant_id AND digest = NEW.digest;
END;
CREATE TRIGGER object_unreferenced_unref AFTER DELETE ON manifest_refs BEGIN
    INSERT OR IGNORE INTO object_unreferenced(tenant_id, digest, created_ms)
    SELECT o.tenant_id, o.digest, o.created_ms FROM objects o
    WHERE o.tenant_id = OLD.tenant_id AND o.digest = OLD.digest
      AND NOT EXISTS(SELECT 1 FROM manifest_refs r
                     WHERE r.tenant_id = OLD.tenant_id AND r.digest = OLD.digest);
END;
CREATE TRIGGER class_usage_ref_ins AFTER INSERT ON manifest_refs
    WHEN NOT EXISTS(SELECT 1 FROM manifest_refs r WHERE r.tenant_id = NEW.tenant_id AND r.digest = NEW.digest
            AND (r.kind != NEW.kind OR r.name != NEW.name OR r.version != NEW.version))
        AND EXISTS(SELECT 1 FROM objects WHERE tenant_id = NEW.tenant_id AND digest = NEW.digest) BEGIN
    UPDATE tenant_usage SET
        artifact_bytes = artifact_bytes + (SELECT len FROM objects WHERE tenant_id = NEW.tenant_id AND digest = NEW.digest),
        upload_bytes = upload_bytes - (SELECT len FROM objects WHERE tenant_id = NEW.tenant_id AND digest = NEW.digest)
    WHERE tenant_id = NEW.tenant_id;
END;
CREATE TRIGGER class_usage_ref_del AFTER DELETE ON manifest_refs
    WHEN NOT EXISTS(SELECT 1 FROM manifest_refs WHERE tenant_id = OLD.tenant_id AND digest = OLD.digest)
        AND EXISTS(SELECT 1 FROM objects WHERE tenant_id = OLD.tenant_id AND digest = OLD.digest) BEGIN
    UPDATE tenant_usage SET
        artifact_bytes = artifact_bytes - (SELECT len FROM objects WHERE tenant_id = OLD.tenant_id AND digest = OLD.digest),
        upload_bytes = upload_bytes + (SELECT len FROM objects WHERE tenant_id = OLD.tenant_id AND digest = OLD.digest)
    WHERE tenant_id = OLD.tenant_id;
END;

-- Objects no manifest names, kept by triggers, so reclamation walks candidates and not every object.
CREATE TABLE object_unreferenced(
    tenant_id BLOB NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, digest),
    FOREIGN KEY(tenant_id, digest) REFERENCES objects(tenant_id, digest) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX object_unreferenced_age ON object_unreferenced(created_ms);

-- Keeps an object from being reclaimed until until_ms, for one named holder.
CREATE TABLE object_leases(
    tenant_id BLOB NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    holder TEXT NOT NULL CHECK(length(holder) BETWEEN 1 AND 255),
    until_ms INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, digest, holder),
    FOREIGN KEY(tenant_id, digest) REFERENCES objects(tenant_id, digest) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX object_leases_expiry ON object_leases(until_ms);

-- ranges are the received byte ranges as pairs of little-endian u64, written after the bytes they describe.
CREATE TABLE uploads(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    declared_len INTEGER NOT NULL CHECK(declared_len >= 0),
    digest BLOB CHECK(digest IS NULL OR length(digest) = 32),
    -- 0 open, 1 committed, 2 aborted; terminal states never reopen.
    state_code INTEGER NOT NULL DEFAULT 0 CHECK(state_code IN (0, 1, 2)),
    ranges BLOB NOT NULL,
    received INTEGER NOT NULL DEFAULT 0 CHECK(received >= 0),
    object_digest BLOB CHECK(object_digest IS NULL OR length(object_digest) = 32),
    expires_ms INTEGER NOT NULL,
    created_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX uploads_expiry ON uploads(expires_ms) WHERE state_code = 0;
CREATE INDEX uploads_object ON uploads(tenant_id, object_digest) WHERE state_code = 1;
CREATE INDEX uploads_aborted ON uploads(expires_ms) WHERE state_code = 2;
CREATE INDEX uploads_open ON uploads(tenant_id, declared_len) WHERE state_code = 0;
CREATE TRIGGER uploads_immutable BEFORE UPDATE ON uploads BEGIN
    SELECT RAISE(ABORT,'upload identity is immutable') WHERE
        NEW.id != OLD.id OR NEW.tenant_id != OLD.tenant_id;
END;
CREATE TRIGGER tenant_usage_upload_ins AFTER INSERT ON uploads
    WHEN NEW.state_code = 0 BEGIN
    INSERT INTO tenant_usage(tenant_id, bytes) VALUES(NEW.tenant_id, NEW.declared_len)
    ON CONFLICT(tenant_id) DO UPDATE SET bytes = bytes + NEW.declared_len;
END;
CREATE TRIGGER tenant_usage_upload_close AFTER UPDATE OF state_code ON uploads
    WHEN OLD.state_code = 0 AND NEW.state_code != 0 BEGIN
    UPDATE tenant_usage SET bytes = bytes - OLD.declared_len
    WHERE tenant_id = OLD.tenant_id;
END;
CREATE TRIGGER class_usage_upload_ins AFTER INSERT ON uploads WHEN NEW.state_code = 0 BEGIN
    INSERT INTO tenant_usage(tenant_id, upload_bytes) VALUES(NEW.tenant_id, NEW.declared_len)
    ON CONFLICT(tenant_id) DO UPDATE SET upload_bytes = upload_bytes + NEW.declared_len;
END;
CREATE TRIGGER class_usage_upload_close AFTER UPDATE OF state_code ON uploads
    WHEN OLD.state_code = 0 AND NEW.state_code != 0 BEGIN
    UPDATE tenant_usage SET upload_bytes = upload_bytes - OLD.declared_len WHERE tenant_id = OLD.tenant_id;
END;

CREATE TABLE artifact_classes(
    name TEXT PRIMARY KEY NOT NULL CHECK(length(name) BETWEEN 1 AND 32),
    max_age_ms INTEGER NOT NULL CHECK(max_age_ms > 0),
    weight INTEGER NOT NULL CHECK(weight BETWEEN 1 AND 100)
) WITHOUT ROWID;
INSERT INTO artifact_classes(name, max_age_ms, weight) VALUES
    ('debug', 604800000, 1),
    ('standard', 2592000000, 1),
    ('evidence', 7776000000, 1),
    ('release', 7776000000, 2);

-- origin_code 0 was captured by a job, 1 attached to the run by a person.
CREATE TABLE artifacts(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    origin_code INTEGER NOT NULL DEFAULT 0 CHECK(origin_code IN (0, 1)),
    run_id BLOB NOT NULL REFERENCES runs(id),
    job_id BLOB REFERENCES jobs(id),
    attempt_id BLOB REFERENCES attempts(id),
    -- Origin 1: who attached it. The name is read through their live membership, so a former member's is not
    -- handed out.
    uploader_id BLOB REFERENCES users(id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
    -- 0 captured, 1 absent (no paths matched), 2 failed (capture or transfer error). Terminal states never reopen.
    state_code INTEGER NOT NULL CHECK(state_code IN (0, 1, 2)),
    manifest_version INTEGER,
    entries INTEGER NOT NULL DEFAULT 0 CHECK(entries >= 0),
    bytes INTEGER NOT NULL DEFAULT 0 CHECK(bytes >= 0),
    retain_until_ms INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    -- Why a failed artifact is missing, when a refusal of the controller made it so.
    failure TEXT CHECK(failure IS NULL OR (state_code = 2 AND length(failure) BETWEEN 1 AND 512)),
    -- The class resolved at insert, the bytes times its weight, and when an administrator pinned the row.
    class TEXT NOT NULL DEFAULT 'standard' CHECK(length(class) BETWEEN 1 AND 32),
    charged_bytes INTEGER NOT NULL DEFAULT 0 CHECK(charged_bytes >= 0),
    pinned_ms INTEGER,
    -- Only a captured artifact names a manifest, and a job artifact stays unique per attempt.
    CHECK((state_code = 0) = (manifest_version IS NOT NULL)),
    UNIQUE(attempt_id, name),
    -- Every row names exactly one producer and nothing else.
    CHECK((origin_code = 0 AND job_id IS NOT NULL AND attempt_id IS NOT NULL AND uploader_id IS NULL)
        OR (origin_code = 1 AND job_id IS NULL AND attempt_id IS NULL AND uploader_id IS NOT NULL))
) WITHOUT ROWID;
CREATE INDEX artifacts_by_run ON artifacts(tenant_id, run_id);
CREATE INDEX artifacts_retention ON artifacts(retain_until_ms);
CREATE INDEX artifacts_reapply ON artifacts(tenant_id, id);
CREATE INDEX artifacts_class_reapply ON artifacts(class, id);
CREATE UNIQUE INDEX artifacts_run_upload ON artifacts(run_id, name) WHERE origin_code = 1;
CREATE TRIGGER artifacts_owner BEFORE INSERT ON artifacts BEGIN
    SELECT RAISE(ABORT,'artifact ownership') WHERE
        (NEW.origin_code = 0 AND NOT EXISTS(
            SELECT 1 FROM attempts a
            JOIN jobs j ON j.id = a.job_id
            JOIN runs r ON r.id = j.run_id
            WHERE a.id = NEW.attempt_id AND a.job_id = NEW.job_id
              AND j.run_id = NEW.run_id AND a.tenant_id = NEW.tenant_id
              AND j.tenant_id = NEW.tenant_id AND r.tenant_id = NEW.tenant_id))
     OR (NEW.origin_code = 1 AND NOT EXISTS(
            SELECT 1 FROM runs r WHERE r.id = NEW.run_id AND r.tenant_id = NEW.tenant_id));
END;
CREATE TRIGGER artifacts_class_known BEFORE INSERT ON artifacts
    WHEN NOT EXISTS(SELECT 1 FROM artifact_classes WHERE name = NEW.class) BEGIN
    SELECT RAISE(ABORT, 'artifact class');
END;
CREATE TRIGGER repo_usage_artifact_ins AFTER INSERT ON artifacts
    WHEN NEW.charged_bytes > 0 BEGIN
    INSERT OR IGNORE INTO repo_usage(tenant_id, repo_id)
        SELECT NEW.tenant_id, (SELECT repo_id FROM runs WHERE id = NEW.run_id);
    UPDATE repo_usage SET artifact_bytes = artifact_bytes + NEW.charged_bytes
        WHERE tenant_id = NEW.tenant_id
          AND repo_id = (SELECT repo_id FROM runs WHERE id = NEW.run_id);
END;
CREATE TRIGGER repo_usage_artifact_del AFTER DELETE ON artifacts
    WHEN OLD.charged_bytes > 0 BEGIN
    UPDATE repo_usage SET artifact_bytes = artifact_bytes - OLD.charged_bytes
        WHERE tenant_id = OLD.tenant_id
          AND repo_id = (SELECT repo_id FROM runs WHERE id = OLD.run_id);
END;
CREATE TRIGGER repo_usage_artifact_reweigh AFTER UPDATE OF charged_bytes ON artifacts
    WHEN NEW.charged_bytes != OLD.charged_bytes BEGIN
    INSERT OR IGNORE INTO repo_usage(tenant_id, repo_id)
        SELECT NEW.tenant_id, (SELECT repo_id FROM runs WHERE id = NEW.run_id);
    UPDATE repo_usage SET artifact_bytes = artifact_bytes + (NEW.charged_bytes - OLD.charged_bytes)
        WHERE tenant_id = NEW.tenant_id
          AND repo_id = (SELECT repo_id FROM runs WHERE id = NEW.run_id);
END;
CREATE TRIGGER artifacts_retention_cap AFTER INSERT ON artifacts BEGIN
    UPDATE artifacts SET retain_until_ms = MIN(retain_until_ms, COALESCE(created_ms + MIN(
        COALESCE((SELECT MIN(COALESCE(rp.artifact_retention_ms, tp.ms), tp.ms) FROM
            (SELECT COALESCE(
                (SELECT artifact_retention_ms FROM storage_policies
                 WHERE tenant_id = NEW.tenant_id AND repo_id = X''),
                (SELECT artifact_retention_ms FROM storage_defaults WHERE id = 1)) AS ms) tp
            LEFT JOIN storage_policies rp ON rp.tenant_id = NEW.tenant_id
                AND rp.repo_id = (SELECT repo_id FROM runs WHERE id = NEW.run_id)),
            9223372036854775807),
        (SELECT max_age_ms FROM artifact_classes WHERE name = NEW.class)),
        retain_until_ms))
    WHERE id = NEW.id;
END;

-- Kept by triggers. bytes counts objects and the declared size of open uploads; the class columns split the same total.
CREATE TABLE tenant_usage(
    tenant_id BLOB PRIMARY KEY NOT NULL REFERENCES tenants(id),
    bytes INTEGER NOT NULL DEFAULT 0 CHECK(bytes >= 0),
    log_bytes INTEGER NOT NULL DEFAULT 0,
    artifact_bytes INTEGER NOT NULL DEFAULT 0 CHECK(artifact_bytes >= 0),
    upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK(upload_bytes >= 0),
    remote_cache_bytes INTEGER NOT NULL DEFAULT 0 CHECK(remote_cache_bytes >= 0),
    worker_cache_bytes INTEGER NOT NULL DEFAULT 0 CHECK(worker_cache_bytes >= 0)
) WITHOUT ROWID;
CREATE INDEX tenant_usage_remote ON tenant_usage(tenant_id) WHERE remote_cache_bytes != 0;

CREATE TABLE repo_usage(
    tenant_id BLOB NOT NULL,
    repo_id BLOB NOT NULL,
    artifact_bytes INTEGER NOT NULL DEFAULT 0,
    log_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(tenant_id, repo_id)
) WITHOUT ROWID;

-- What an administrator decided about the deployment: one JSON document that holds only what differs from the defaults
-- (`settings::Settings`). `storage_defaults`, `artifact_classes` and `auto_join_domains` are derived from it, for the statements and
-- triggers that need them in SQL.
CREATE TABLE settings(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    body TEXT NOT NULL CHECK(json_valid(body)),
    updated_ms INTEGER NOT NULL
);

CREATE TABLE storage_defaults(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    quota_bytes INTEGER NOT NULL CHECK(quota_bytes >= 0),
    tenant_quota_bytes INTEGER NOT NULL CHECK(tenant_quota_bytes >= 0),
    log_retention_ms INTEGER NOT NULL CHECK(log_retention_ms > 0),
    artifact_retention_ms INTEGER NOT NULL CHECK(artifact_retention_ms > 0),
    run_artifact_bytes INTEGER NOT NULL CHECK(run_artifact_bytes > 0),
    installed_ms INTEGER NOT NULL,
    default_class TEXT NOT NULL DEFAULT 'standard' CHECK(length(default_class) BETWEEN 1 AND 32),
    soft_percent INTEGER NOT NULL DEFAULT 80 CHECK(soft_percent BETWEEN 1 AND 100),
    hard_percent INTEGER NOT NULL DEFAULT 100 CHECK(hard_percent BETWEEN 1 AND 100),
    personal_quota_bytes INTEGER NOT NULL DEFAULT 10737418240 CHECK(personal_quota_bytes >= 0)
);

-- A tenant's own limits (repo_id empty) or a repository's; NULL inherits from the level above.
CREATE TABLE storage_policies(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    repo_id BLOB NOT NULL DEFAULT X'',
    quota_bytes INTEGER CHECK(quota_bytes IS NULL OR quota_bytes >= 0),
    log_retention_ms INTEGER CHECK(log_retention_ms IS NULL OR log_retention_ms > 0),
    artifact_retention_ms INTEGER CHECK(artifact_retention_ms IS NULL OR artifact_retention_ms > 0),
    soft_percent INTEGER CHECK(soft_percent IS NULL OR soft_percent BETWEEN 1 AND 100),
    hard_percent INTEGER CHECK(hard_percent IS NULL OR hard_percent BETWEEN 1 AND 100),
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, repo_id)
) WITHOUT ROWID;
CREATE TRIGGER storage_policies_owner BEFORE INSERT ON storage_policies
    WHEN NEW.repo_id != X'' BEGIN
    SELECT RAISE(ABORT,'storage policy ownership') WHERE NOT EXISTS(
        SELECT 1 FROM repos WHERE id = NEW.repo_id AND tenant_id = NEW.tenant_id);
END;
CREATE TRIGGER storage_policies_identity BEFORE UPDATE ON storage_policies BEGIN
    SELECT RAISE(ABORT,'storage policy identity') WHERE
        NEW.tenant_id != OLD.tenant_id OR NEW.repo_id != OLD.repo_id;
END;

CREATE TABLE storage_notices(
    tenant_id BLOB PRIMARY KEY REFERENCES tenants(id),
    threshold_percent INTEGER NOT NULL CHECK(threshold_percent BETWEEN 1 AND 100),
    used_bytes INTEGER NOT NULL CHECK(used_bytes >= 0),
    limit_bytes INTEGER NOT NULL CHECK(limit_bytes > 0),
    -- 1: queued to the tenant's administrators in the mail outbox; 2: the storage page only.
    delivery INTEGER NOT NULL CHECK(delivery IN (1, 2)),
    notified_ms INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE storage_class_snapshots(
    tenant_id BLOB NOT NULL REFERENCES tenants(id),
    day INTEGER NOT NULL CHECK(day >= 0),
    taken_ms INTEGER NOT NULL,
    artifact_bytes INTEGER NOT NULL CHECK(artifact_bytes >= 0),
    upload_bytes INTEGER NOT NULL CHECK(upload_bytes >= 0),
    log_bytes INTEGER NOT NULL CHECK(log_bytes >= 0),
    remote_cache_bytes INTEGER NOT NULL CHECK(remote_cache_bytes >= 0),
    worker_cache_bytes INTEGER NOT NULL CHECK(worker_cache_bytes >= 0),
    PRIMARY KEY(tenant_id, day)
) WITHOUT ROWID;
CREATE TRIGGER storage_class_snapshots_bound AFTER INSERT ON storage_class_snapshots BEGIN
    DELETE FROM storage_class_snapshots WHERE tenant_id = NEW.tenant_id AND day <= COALESCE((
        SELECT day FROM storage_class_snapshots WHERE tenant_id = NEW.tenant_id
        ORDER BY day DESC LIMIT 1 OFFSET 90), -1);
END;

-- ====
-- Mail
-- ====

CREATE TABLE mail_settings(
    id INTEGER PRIMARY KEY CHECK(id = 1),
    enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
    public_url TEXT CHECK(public_url IS NULL OR length(public_url) BETWEEN 1 AND 512),
    updated_ms INTEGER NOT NULL,
    CHECK(enabled = 0 OR public_url IS NOT NULL)
);
INSERT INTO mail_settings(id, enabled, updated_ms) VALUES (1, 0, 0);

CREATE TABLE mail_outbox(
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 16),
    -- 1 verification, 2 invitation, 3 storage threshold notice
    kind INTEGER NOT NULL CHECK(kind IN (1, 2, 3)),
    recipient TEXT NOT NULL CHECK(length(recipient) BETWEEN 3 AND 254),
    body BLOB CHECK(body IS NULL OR length(body) BETWEEN 1 AND 16384),
    -- 0 pending, 1 delivered to Resend, 2 given up (with `reason`)
    state INTEGER NOT NULL DEFAULT 0 CHECK(state IN (0, 1, 2)),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    next_attempt_ms INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    settled_ms INTEGER,
    reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 128),
    CHECK((state = 0) = (body IS NOT NULL)),
    CHECK((state = 0) = (settled_ms IS NULL))
) WITHOUT ROWID;
CREATE INDEX mail_outbox_due ON mail_outbox(next_attempt_ms) WHERE state = 0;
CREATE INDEX mail_outbox_settled ON mail_outbox(settled_ms) WHERE state != 0;
CREATE INDEX mail_outbox_by_recipient ON mail_outbox(recipient, created_ms);
