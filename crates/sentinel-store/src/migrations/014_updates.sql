-- New releases of Sentinel: what was found, what was asked of the updater, and what it said.
CREATE TABLE updates(
    id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1),
    -- `updates::Found` as JSON, and the tag of the answer it is from.
    found TEXT,
    etag TEXT,
    checked_ms INTEGER,
    check_error TEXT,
    -- Somebody wants to know now.
    look INTEGER NOT NULL DEFAULT 0 CHECK(look IN (0, 1)),
    -- Counts the requests, so that the answer to one is not taken for the answer to another.
    number INTEGER NOT NULL DEFAULT 0,
    -- The version of the request that is open.
    version TEXT,
    asked_ms INTEGER,
    -- NULL also from the command line of the controller's machine, and for an update by itself.
    asked_by BLOB REFERENCES users(id) ON DELETE SET NULL,
    -- `sentinel_protocol::update::Status` as JSON: what the updater said last.
    status TEXT,
    -- The workers follow although nothing is installed by itself.
    workers_asked INTEGER NOT NULL DEFAULT 0 CHECK(workers_asked IN (0, 1)),
    CHECK((version IS NULL) = (asked_ms IS NULL)),
    CHECK(version IS NOT NULL OR asked_by IS NULL)
);
-- The workers that were to run another release, and how far they are. A row goes when its worker does.
CREATE TABLE worker_updates(
    worker_id BLOB PRIMARY KEY NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
    version TEXT NOT NULL,
    -- 0 finishes its jobs, 1 was told, 2 failed, 3 another time, 4 came back with it.
    state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 4),
    -- Since when, by the steady clock. It is the number of the request from when the worker was told.
    since_ms INTEGER NOT NULL,
    -- It was the update that drained the worker, and not a person.
    drained INTEGER NOT NULL CHECK(drained IN (0, 1)),
    detail TEXT
);
