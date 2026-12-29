-- What GitHub shows for one name on one commit is worked out from all of them, those of events that did not run included.
DROP INDEX check_publications_head;
CREATE INDEX check_publications_head ON check_publications(repo_id, head_sha, name);
-- Whether the pull request that a run was for is closed.
CREATE INDEX pr_deliveries_head ON pr_deliveries(repo_id, head_sha, number);
