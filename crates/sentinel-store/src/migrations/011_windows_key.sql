-- The product key that turns the platform's Windows images into a licensed edition. There is one, or none.
CREATE TABLE windows_key(
    id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1),
    -- As DISM names it.
    edition TEXT NOT NULL,
    sealed BLOB NOT NULL,
    -- The last group, which is all that is ever shown.
    tail TEXT NOT NULL CHECK(length(tail) = 5),
    -- NULL from the command line of the controller's machine.
    set_by BLOB REFERENCES users(id),
    set_ms INTEGER NOT NULL
);
