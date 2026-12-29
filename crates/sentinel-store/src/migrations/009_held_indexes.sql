-- What is held is summed for each job that is placed: cores until released_ms, memory and disk until freed_ms. The sums read
-- these indexes alone, so a column that a sum asks for has to be in them.
DROP INDEX attempts_held_by_worker;
CREATE INDEX attempts_held_by_worker ON attempts(worker_id, tenant_id, cpu_millis, memory_bytes, disk_bytes, released_ms)
    WHERE freed_ms IS NULL;
-- What a repository has at work, in all and on one worker. An attempt leaves this index once, with its verdict.
DROP INDEX attempts_held_by_repo;
CREATE INDEX attempts_held_by_repo ON attempts(tenant_id, repo_id, worker_id, cpu_millis, memory_bytes)
    WHERE released_ms IS NULL;
