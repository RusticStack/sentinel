-- The commits of a GitHub repository whose checks of other Apps are kept without a run: the newest pushes to the default
-- branch (pull 0) and where each open pull request is. ref_name is the branch pushed to, or the pull request's own.
CREATE TABLE github_commits(
    tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
    repo_id BLOB NOT NULL CHECK(length(repo_id) = 16),
    pull INTEGER NOT NULL CHECK(pull >= 0),
    head_sha TEXT NOT NULL CHECK(length(head_sha) IN (40, 64)),
    ref_name TEXT NOT NULL CHECK(length(ref_name) BETWEEN 1 AND 1024),
    subject TEXT CHECK(subject IS NULL OR length(subject) BETWEEN 1 AND 256),
    author TEXT CHECK(author IS NULL OR length(author) BETWEEN 1 AND 128),
    at_ms INTEGER NOT NULL,
    PRIMARY KEY(repo_id, pull, head_sha),
    FOREIGN KEY(tenant_id, repo_id) REFERENCES repos(tenant_id, id)
) WITHOUT ROWID;
CREATE INDEX github_commits_head ON github_commits(repo_id, head_sha);

-- What the events that are still there tell.
INSERT INTO github_commits(tenant_id, repo_id, pull, head_sha, ref_name, subject, author, at_ms)
SELECT tenant_id, repo_id, 0, new_sha, ref_name, subject, author, received_ms
FROM (
    SELECT d.*, row_number() OVER (PARTITION BY d.repo_id ORDER BY d.received_ms DESC, d.id DESC) AS place
    FROM webhook_deliveries d JOIN repos r ON r.id = d.repo_id
    WHERE d.provider = 'github' AND d.event = 'push' AND d.ref_name = 'refs/heads/' || r.default_branch
      AND length(d.new_sha) IN (40, 64) AND d.new_sha GLOB '*[^0]*'
) WHERE place <= 20
ON CONFLICT DO NOTHING;
INSERT INTO github_commits(tenant_id, repo_id, pull, head_sha, ref_name, subject, author, at_ms)
SELECT tenant_id, repo_id, number, head_sha, head_ref, subject, author, at
FROM (
    SELECT *, row_number() OVER (PARTITION BY repo_id ORDER BY at DESC) AS place
    FROM (
        SELECT p.*, d.subject, d.author, COALESCE(p.updated_ms, d.received_ms) AS at,
            row_number() OVER (PARTITION BY p.repo_id, p.number
                ORDER BY COALESCE(p.updated_ms, d.received_ms) DESC, p.action = 'closed' DESC, d.id DESC) AS latest
        FROM pr_deliveries p JOIN webhook_deliveries d ON d.id = p.delivery_id
    ) WHERE latest = 1 AND action != 'closed'
) WHERE place <= 50;
