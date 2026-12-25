# sentinel-store

One process owns the database, and one thread writes it.

- `store.writer().write(move |tx| ..)` queues a closure for that thread, so everybody waits behind it. Read, hash, compress and touch files before calling it.
- `Error::WriteAmbiguous` means the write may have committed. Read back before retrying, and shape writes so that a second one is harmless.
- `store.read(|conn| ..)` borrows from a small pool and fails with `Overloaded` when it is empty. Never wait, stream or open files inside it.
- Periodic passes go through `sweep`: a row that cannot be decoded or handled is undone, counted and reported while the pass goes on. A `?` inside a loop over rows lets one bad row stop everyone's work.
- Tenant data is filtered by tenant or principal in the SQL itself, never afterwards in Rust.
- A query on a table that grows needs an index and a test on its `EXPLAIN QUERY PLAN`; several modules show the pattern.
- State changes of a job, and whatever follows from them, belong in the transaction that checks the fence.
