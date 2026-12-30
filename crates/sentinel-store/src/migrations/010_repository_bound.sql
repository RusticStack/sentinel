-- What the jobs of one repository may hold together of each worker, in percent of its cores and of its memory. 100 is no bound.
-- In a pool that organizations share without shares it bounds each organization too. A repository's own goes before the pool's.
ALTER TABLE pools ADD COLUMN hold_percent INTEGER NOT NULL DEFAULT 67 CHECK(hold_percent BETWEEN 1 AND 100);
ALTER TABLE repos ADD COLUMN hold_percent INTEGER CHECK(hold_percent BETWEEN 1 AND 100);
-- The smallest job a repository has waiting. A worker with less room than that need not read its queue.
CREATE INDEX jobs_ready_size ON jobs(tenant_id, repo_id, cpu_millis) WHERE state_code = 1;
