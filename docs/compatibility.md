# Changing a format

For contributors. Data that an installation holds, and workers that still run the build before, have to keep working through an upgrade, by these rules. They apply since the database schema is frozen, although there has been no release yet; until there is one, only the HTTP API may still change what it has.

## Where each format lives

Each has one module with one encoder and one decoder, and states its version first. Nothing else reads the bytes.

| Format | Module | What a reader does with a version it does not know |
|---|---|---|
| Metadata database | `sentinel-store/src/schema.rs`, `migrations/` | Refuses to open it |
| Worker protocol | `sentinel-protocol/src/negotiate.rs` (versions), `sentinel-link/src/session/messages.rs` (messages), `codec.rs` (encoding) | Refuses the session at the hello |
| Guest agent | `sentinel-protocol/src/agent.rs` | Refuses the microVM |
| Release manifest, its signature | `sentinel/src/update/manifest.rs`, `sentinel-auth/src/release.rs` | Installs nothing |
| Request for an update, and its status | `sentinel-protocol/src/update.rs` | Does not take the request; shows no status |
| Marker of a switch between releases (`switch.json`) | `sentinel/src/host/release.rs` | Removes it and leaves what is installed |
| Run spec | `sentinel-pipeline/src/run.rs` | The worker fails the job in preparation, without running it |
| Attempt summary | `sentinel-protocol/src/summary.rs` | Records the job's result without its details |
| Object manifest | `sentinel-store/src/objects/manifests.rs` | Reports the manifest as corrupt |
| Log segments and index | `sentinel-store/src/logs/` | Reports the log as corrupt |
| Sealed values, `master.key` | `sentinel-auth/src/sealed.rs` | Refuses to open them |
| Backup | `sentinel-store/src/backup.rs` | Refuses to verify or restore it |
| Cursors | `sentinel-protocol/src/cursor.rs` | Answers `invalid_cursor` |
| Worker cache entries | `sentinel-cache/src/manifest.rs` | Misses, and builds the entry again |
| HTTP API, errors | [API](api.md), [protocol](api.md#errors) | Ignores fields it does not know |

## Rules

- **Never edit what an installation has got.** A changed layout is a new version. A decoder accepts exactly its versions and refuses trailing bytes, so a mistake is an error and not a wrong value.
- **Postcard names nothing.** A field added to a struct, even an optional one at the end, makes every older reader fail. `#[serde(default)]` does not help.
- **Measurements of an attempt are appended.** The settlement a worker sends, and the summary from format 3 on, are the exception to the two rules above: their readers pass over what follows the parts they know. A new measurement goes behind the last one, may be missing, and needs neither a format nor a protocol version. Nothing that decides anything goes there.
- **A way back costs at most details.** The release before starts again on a database that has its schema (`rollback`), and does not know a format that is newer than it. A new version of what is stored may then hide what an attempt measured and how its steps ended, and never its result. Where more depends on it, one release learns to read the version and the next one writes it. Log records with a checksum, in segments and in the worker's spool, are at the first of these steps: they are read and checked, and not written, because a release that does not know them cuts the log where the first one stands and does not deliver the spool.
- **The database moves forward only.** Add `migrations/NNN_name.sql` and append it to `MIGRATIONS`; its position is its number. An upgrade runs all it needs in one transaction. Never edit one that has shipped, the baseline included: a test compares each with its hash in `FROZEN`. Another one upgrades the rows in `tests/filled/` of every frozen schema. Foreign keys are off while migrations run and checked at the end, so a table that others refer to can be rebuilt; set `legacy_alter_table` around that, or the renaming fails on triggers that name the table.
- **What the database holds outlives the release that wrote it.** Run specs, summaries, manifests, sealed values and logs stay readable for as long as their rows are kept: the decoder keeps the old version, and the encoder writes only the new one. A format that can be rewritten in place, like sealed values, may drop the old version one release after the pass that rewrites it.
- **Controllers are upgraded before workers.** A new message or field raises `SUPPORTED_MAX` and is sent only on a session that negotiated it. On an older one both ends go without what the message is for, and jobs run as before. `SUPPORTED_MIN` follows no earlier than the next release. `Hello` and the rejection are read before a version is agreed, so their layout never changes.
- **A run spec goes to workers that may be older.** Write the new version only when the spec needs it, and place such a job only on a worker whose protocol version reads it.
- **Capability bits and stored codes are never reused**, and an unknown bit is ignored.
- **The HTTP API grows within `v1`.** Add routes, fields and error codes; never remove, rename or retype one.
- **What is only a cache may be thrown away.** Raise its version and keep no reader.
