-- The free space of the controller's disk, once an hour for a week: what tells when it will be full.
CREATE TABLE storage_free(
    -- Hours since 1970.
    hour INTEGER PRIMARY KEY NOT NULL,
    free_bytes INTEGER NOT NULL,
    -- 1 in the hour in which the platform's administrators were warned. None again while such a row is here.
    told INTEGER NOT NULL DEFAULT 0 CHECK(told IN (0, 1))
);
