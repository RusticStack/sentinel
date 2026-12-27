# Upgrades

For whoever runs a controller. The data directory in the examples is `/var/lib/sentinel`.

An installed deployment is upgraded with `sentinel server upgrade` and taken back with `sentinel server rollback` ([deployment](deployment.md#upgrade)). They follow the steps below, which are also the ones for a deployment made by hand.

## How an upgrade works

1. Take a [backup](operate.md#back-up), and keep `master.key` somewhere the backup is not.
2. Ask the **new** binary what it would do. It writes nothing, and the old controller may keep running:

   ```sh
   sentinel admin upgrade check --data-dir /var/lib/sentinel
   ```

   It reports the schema of the database and of the binary, SQLite's own integrity check, the free space needed (twice the database), whether `master.key` is there for the sealed values, where the copy will be kept, and which enrolled workers the new release would refuse. It exits 2 when something is in the way.
3. Stop the controller, replace the binary, and the web interface with it, and start the controller. The first command of the new release that opens the database upgrades it, a host-local `sentinel admin` command included.
4. Upgrade the workers at your own pace. A worker and a controller that share no protocol version part at the hello, and the worker's log says which side has to move. `GET /api/v1/workers` shows the version and software of each.

A database is refused, and left as it was, when a newer release has already upgraded it, or when no release of Sentinel made it. The second includes the databases of development builds from before the first release: start those over with an empty data directory.

## What is copied

Before it changes a database, the controller copies it beside the original: `metadata.sqlite.v001` is the database as it was at schema 1. The copy takes its name only once it is durable, and the newest two are kept. The log line `schema_upgraded` names it. Objects, logs and keys are not copied, because an upgrade does not change them.

The whole upgrade of the database is one transaction. When any part of it fails, the controller does not start and the database is still at its old schema, so the older release starts again without the copy.

## Going back

An older release never runs on a database a newer one has upgraded. To go back:

1. Stop the controller.
2. Replace `metadata.sqlite` with the copy, and delete `metadata.sqlite-wal` and `metadata.sqlite-shm`.
3. Start the older release.

What was written after the upgrade is lost from the database. The files it left are collected by the storage pass, and the workers report what they still hold when they reconnect. If the copy is gone, [restore](operate.md#restore) the last backup from before the upgrade with the older release.
