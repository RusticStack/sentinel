-- What a worker last said of its Windows image, and the activation that was asked for since.
CREATE TABLE windows_images(
    worker_id BLOB PRIMARY KEY NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
    -- `sentinel_protocol::windows::Image` as JSON.
    image TEXT NOT NULL,
    said_ms INTEGER NOT NULL,
    -- NULL when nothing is asked for. The key goes to the worker once: `given_ms` is written before it is sent.
    asked_ms INTEGER,
    -- NULL also from the command line of the controller's machine.
    asked_by BLOB REFERENCES users(id),
    given_ms INTEGER,
    CHECK(asked_ms IS NOT NULL OR (asked_by IS NULL AND given_ms IS NULL))
);
