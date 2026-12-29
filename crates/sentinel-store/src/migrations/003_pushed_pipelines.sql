-- Which pipelines a push to the default branch starts, as its newest resolved one found them in the file: their names as a
-- JSON array, null for the one without a name. pushed_ref is the branch that was the default one then, pushed_ms when that
-- push was received. All NULL until a push told.
ALTER TABLE repos ADD COLUMN pushed_ref TEXT CHECK(pushed_ref IS NULL OR length(pushed_ref) BETWEEN 1 AND 1024);
ALTER TABLE repos ADD COLUMN pushed_ms INTEGER CHECK((pushed_ms IS NULL) = (pushed_ref IS NULL));
ALTER TABLE repos ADD COLUMN pushed_pipelines TEXT
    CHECK((pushed_pipelines IS NULL) = (pushed_ref IS NULL) AND length(pushed_pipelines) <= 4000);
