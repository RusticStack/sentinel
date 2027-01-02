//! What an administrator decides about the deployment and may change while it runs.
//!
//! The database keeps only what differs from the defaults, so a default can improve with a release. The store holds the
//! settings in force ([`Store::settings`]); whoever acts on one reads it there at the moment it matters.

use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sentinel_core::{RunnerClass, UnixMillis};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    Error, Result, Store, auto_join,
    cleanup::Kind,
    local_auth::{Event, audit},
    registration::Authority,
    retention::{self, Classes, Deployment},
    shorter::{self, Level, Shorten, Waiting},
};

const MAX_DESTINATIONS: usize = 128;
const MAX_RUNNER_CLASSES: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub placement_order: PlacementOrder,
    /// The hosts a repository may be fetched from: `https://host[:port]` or `ssh://user@host[:port]`.
    pub source_destinations: Vec<String>,
    /// `domain=organization`: who has a verified address there joins that organization.
    pub auto_join: Vec<String>,
    pub runners: Runners,
    pub backup: Backup,
    pub storage: Storage,
    pub updates: Updates,
}

/// What becomes of a new release of Sentinel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Updates {
    pub mode: UpdateMode,
    /// The hours in which a release is installed by itself, in the time of the controller's machine: from the first up to
    /// the second, past midnight if that is smaller, and all day if they are the same.
    pub from_hour: u8,
    pub to_hour: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateMode {
    /// Nobody is asked, and nothing is installed.
    Off,
    /// A release is looked for and shown.
    #[default]
    Tell,
    /// It is installed too.
    Auto,
}

impl Updates {
    pub fn is_open(&self, hour: u8) -> bool {
        let (from, to) = (self.from_hour, self.to_hour);
        match from.cmp(&to) {
            std::cmp::Ordering::Less => (from..to).contains(&hour),
            std::cmp::Ordering::Equal => true,
            std::cmp::Ordering::Greater => hour >= from || hour < to,
        }
    }
}

/// How free workers are ordered once it is decided what each of them may take.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlacementOrder {
    /// Earliest expected finish first: the fastest eligible worker.
    #[default]
    Fastest,
    /// Highest operator priority first, then earliest expected finish. The priority overrides speed and nothing else:
    /// the order only decides which free worker is asked first.
    Priority,
}

impl PlacementOrder {
    pub const fn as_str(self) -> &'static str {
        match self {
            PlacementOrder::Fastest => "fastest",
            PlacementOrder::Priority => "priority",
        }
    }
}

/// Runner mode: what this deployment serves of GitHub's jobs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Runners {
    /// The classes a workflow may name in `runs-on`. None: runner mode serves nothing.
    pub classes: Vec<String>,
    /// The organization runner group runners join. It must not admit public repositories.
    pub group_id: u64,
}

impl Default for Runners {
    fn default() -> Self {
        Runners {
            classes: Vec::new(),
            group_id: 1,
        }
    }
}

impl Runners {
    pub fn parsed(&self) -> Vec<RunnerClass> {
        self.classes
            .iter()
            .filter_map(|label| RunnerClass::parse(label))
            .collect()
    }
}

/// When the controller backs itself up. Where to is in the configuration file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Backup {
    pub interval_secs: u64,
    pub keep: usize,
}

impl Default for Backup {
    fn default() -> Self {
        // A loss costs the interval and how long a backup takes: ten minutes of the one-hour objective are left for that.
        Backup {
            interval_secs: 3_000,
            keep: 24,
        }
    }
}

impl Backup {
    /// Whether backups go that would still be there under `was`: with a smaller number at once, and as soon as they reach
    /// back less far, because each new one pushes out the oldest.
    fn loses_some_of(&self, was: &Backup) -> bool {
        let reach = |of: &Backup| of.interval_secs.saturating_mul(of.keep as u64);
        self.keep < was.keep || reach(self) < reach(was)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Storage {
    /// What every tenant may store together; 0 is unlimited.
    pub quota_bytes: u64,
    /// What an organization inherits: `None` is sized from the disk, 0 unlimited.
    pub tenant_quota_bytes: Option<u64>,
    /// The same for a personal namespace.
    pub personal_quota_bytes: Option<u64>,
    pub soft_percent: u8,
    pub hard_percent: u8,
    pub log_retention_secs: u64,
    pub artifact_retention_secs: u64,
    /// Artifact bytes one run may store.
    pub run_artifact_bytes: u64,
    /// What the controller fetches of a repository to read its pipeline at one commit.
    pub source_fetch_bytes: u64,
}

impl Default for Storage {
    fn default() -> Self {
        let d = Deployment::default();
        Storage {
            quota_bytes: d.quota_bytes,
            tenant_quota_bytes: None,
            personal_quota_bytes: None,
            soft_percent: d.soft_percent,
            hard_percent: d.hard_percent,
            log_retention_secs: (d.log_retention_ms / 1_000).unsigned_abs(),
            artifact_retention_secs: (d.artifact_retention_ms / 1_000).unsigned_abs(),
            run_artifact_bytes: d.run_artifact_bytes,
            source_fetch_bytes: 512 << 20,
        }
    }
}

impl Storage {
    /// The limits in force on a data file system of `total` bytes.
    pub fn deployment(&self, total: u64) -> Deployment {
        let (tenant, personal) = retention::sized_quota(total);
        Deployment {
            quota_bytes: self.quota_bytes,
            tenant_quota_bytes: self.tenant_quota_bytes.unwrap_or(tenant),
            personal_quota_bytes: self.personal_quota_bytes.unwrap_or(personal),
            log_retention_ms: (self.log_retention_secs * 1_000).cast_signed(),
            artifact_retention_ms: (self.artifact_retention_secs * 1_000).cast_signed(),
            run_artifact_bytes: self.run_artifact_bytes,
            soft_percent: self.soft_percent,
            hard_percent: self.hard_percent,
        }
    }

    /// The artifact classes, none kept longer than the deployment keeps any artifact.
    fn classes(&self) -> Classes {
        let longest = (self.artifact_retention_secs * 1_000).cast_signed();
        let mut classes = Classes::default();
        for class in &mut classes.classes {
            class.max_age_ms = class.max_age_ms.min(longest);
        }
        classes
    }
}

impl Settings {
    fn check(&self) -> Result<auto_join::Parsed> {
        let refuse = |what: &'static str| Err(Error::InvalidInput(what));
        let approved = |host: &String| {
            sentinel_protocol::source::remote(&format!("{host}/repo.git")) == Some(host.as_str())
        };
        if self.source_destinations.len() > MAX_DESTINATIONS
            || !self.source_destinations.iter().all(approved)
        {
            return refuse(
                "source_destinations: at most 128 of https://host[:port] or ssh://user@host[:port]",
            );
        }
        let classes = self.runners.parsed();
        let repeated = classes
            .iter()
            .enumerate()
            .any(|(at, class)| classes[..at].contains(class));
        if classes.len() != self.runners.classes.len()
            || classes.len() > MAX_RUNNER_CLASSES
            || repeated
        {
            return refuse(
                "runners.classes: at most 32 different classes such as sentinel-4vcpu-ubuntu-2404",
            );
        }
        if self.runners.group_id == 0 {
            return refuse("runners.group_id: GitHub's id of a runner group");
        }
        if !(300..=7 * 86_400).contains(&self.backup.interval_secs) {
            return refuse("backup.interval_secs: 300 to 604800");
        }
        if !(1..=1_000).contains(&self.backup.keep) {
            return refuse("backup.keep: 1 to 1000");
        }
        let s = &self.storage;
        let quotas = [
            Some(s.quota_bytes),
            s.tenant_quota_bytes,
            s.personal_quota_bytes,
        ];
        if quotas
            .into_iter()
            .flatten()
            .any(|q| i64::try_from(q).is_err())
        {
            return refuse("storage quotas: too large");
        }
        if !(1..=100).contains(&s.soft_percent)
            || !(1..=100).contains(&s.hard_percent)
            || s.soft_percent > s.hard_percent
        {
            return refuse(
                "storage.soft_percent and storage.hard_percent: 1 to 100, soft at most hard",
            );
        }
        let kept = 3_600..=366 * 86_400;
        if !kept.contains(&s.log_retention_secs) || !kept.contains(&s.artifact_retention_secs) {
            return refuse(
                "storage.log_retention_secs and storage.artifact_retention_secs: 3600 to 31622400",
            );
        }
        if !(1 << 20..=1 << 40).contains(&s.run_artifact_bytes) {
            return refuse("storage.run_artifact_bytes: 1 MiB to 1 TiB");
        }
        if !(16 << 20..=64 << 30).contains(&s.source_fetch_bytes) {
            return refuse("storage.source_fetch_bytes: 16 MiB to 64 GiB");
        }
        if self.updates.from_hour > 23 || self.updates.to_hour > 23 {
            return refuse("updates.from_hour and updates.to_hour: 0 to 23");
        }
        let joins = auto_join::parse(&self.auto_join.join(","));
        match joins.ignored.first() {
            Some(entry) => refuse(entry.reason.as_str()),
            None => Ok(joins),
        }
    }
}

pub fn load(conn: &Connection) -> Result<Settings> {
    serde_json::from_value(Value::Object(stated(conn)?)).map_err(|_| Error::Corrupt("settings"))
}

fn stated(conn: &Connection) -> Result<Map<String, Value>> {
    let body: Option<String> = conn
        .prepare_cached("SELECT body FROM settings WHERE id = 1")?
        .query_row([], |r| r.get(0))
        .optional()?;
    match body {
        Some(body) => serde_json::from_str(&body).map_err(|_| Error::Corrupt("settings")),
        None => Ok(Map::new()),
    }
}

/// Applies a JSON merge patch (RFC 7386): `null` returns a setting to its default, a list is replaced as a whole.
fn merge(stated: &mut Map<String, Value>, patch: Map<String, Value>) {
    for (key, value) in patch {
        match value {
            Value::Null => {
                stated.remove(&key);
            }
            Value::Object(patch) => {
                let inner = stated
                    .entry(key)
                    .or_insert_with(|| Value::Object(Map::new()));
                if !inner.is_object() {
                    *inner = Value::Object(Map::new());
                }
                if let Value::Object(inner) = inner {
                    merge(inner, patch);
                }
            }
            value => {
                stated.insert(key, value);
            }
        }
    }
}

/// Changes what `patch` names, for the running deployment and for every start to come, also where that shortens a retention.
/// The caller hands the returned limits to its object store.
pub fn change(
    store: &Store,
    authority: Authority,
    patch: Value,
    now: UnixMillis,
) -> Result<Deployment> {
    change_with(store, authority, patch, Shorten::Now, now)
}

pub fn change_with(
    store: &Store,
    authority: Authority,
    patch: Value,
    how: Shorten,
    now: UnixMillis,
) -> Result<Deployment> {
    apply(store, By::Asked(authority, how), patch, now)
}

/// Puts a shorter time in force that has waited long enough. All of it is done again when it is called again. `Conflict` when
/// another one was set in the meantime.
pub(crate) fn shorten(store: &Store, one: Waiting, now: UnixMillis) -> Result<Deployment> {
    let secs = one.retention_ms.map(|ms| ms / 1_000);
    let patch = json!({ "storage": { key_of(one.kind): secs } });
    apply(store, By::Waited(one), patch, now)
}

enum By {
    Asked(Authority, Shorten),
    /// It carries out what was asked for before.
    Waited(Waiting),
}

const fn key_of(kind: Kind) -> &'static str {
    match kind {
        Kind::Logs => "log_retention_secs",
        Kind::Artifacts => "artifact_retention_secs",
    }
}

/// Takes a shorter retention out of `stated` again and has it wait, or refuses it.
fn hold_back(
    tx: &Transaction<'_>,
    (authority, how): (&Authority, Shorten),
    before: &Map<String, Value>,
    stated: &mut Map<String, Value>,
    (was, wanted): (&Storage, &Storage),
    now: UnixMillis,
) -> Result<()> {
    for (kind, was, wanted) in [
        (
            Kind::Logs,
            was.log_retention_secs,
            wanted.log_retention_secs,
        ),
        (
            Kind::Artifacts,
            was.artifact_retention_secs,
            wanted.artifact_retention_secs,
        ),
    ] {
        if was == wanted {
            continue;
        }
        match (wanted < was, how) {
            (true, Shorten::Refused) => return Err(shorter::UNCONFIRMED),
            (true, Shorten::Later) => {
                let of = |from: &Map<String, Value>| {
                    from.get("storage")
                        .and_then(|storage| storage.get(key_of(kind)))
                        .cloned()
                };
                let own = of(stated).map(|_| (wanted * 1_000).cast_signed());
                shorter::wait(tx, authority, Level::Platform, kind, own, now)?;
                let old = of(before).unwrap_or(Value::Null);
                let mut patch = Map::new();
                patch.insert("storage".to_owned(), json!({ key_of(kind): old }));
                merge(stated, patch);
            }
            _ => shorter::replaced(tx, Level::Platform, kind)?,
        }
    }
    Ok(())
}

fn read_stated(stated: &Map<String, Value>) -> Result<Settings> {
    serde_json::from_value(Value::Object(stated.clone()))
        .map_err(|_| Error::InvalidInput("setting: unknown name or wrong type"))
}

fn apply(store: &Store, by: By, patch: Value, now: UnixMillis) -> Result<Deployment> {
    let Value::Object(patch) = patch else {
        return Err(Error::InvalidInput("settings: an object of what to change"));
    };
    let total = store.disk_bytes();
    // Two changes take effect in the order they were committed.
    let _order = store.changing.lock().unwrap_or_else(|p| p.into_inner());
    let (settings, installed, restamp) = store.writer().write(move |tx| {
        match &by {
            By::Asked(authority, _) => authority.require_privileged(tx)?,
            By::Waited(one) if !shorter::waits(tx, Level::Platform, *one)? => {
                return Err(Error::Conflict);
            }
            By::Waited(_) => {}
        }
        let names = patch.keys().cloned().collect::<Vec<_>>().join(" ");
        let before = stated(tx)?;
        let was = load(tx)?;
        let mut stated = before.clone();
        merge(&mut stated, patch);
        let mut settings = read_stated(&stated)?;
        let joins = settings.check()?;
        if let By::Asked(authority, how) = &by {
            // Backups go one by one as new ones are made, so a proof is enough: until then the old values keep them.
            if settings.backup.loses_some_of(&was.backup) && *how == Shorten::Refused {
                return Err(shorter::UNCONFIRMED);
            }
            let times = (&was.storage, &settings.storage);
            hold_back(tx, (authority, *how), &before, &mut stated, times, now)?;
            settings = read_stated(&stated)?;
        }
        if let Some(refused) = auto_join::record(tx, &joins.rules)?.first() {
            return Err(Error::InvalidInput(refused.reason.as_str()));
        }
        let installed = install(tx, &settings, total)?;
        tx.execute(
            "INSERT INTO settings(id, body, updated_ms) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET body = excluded.body, updated_ms = excluded.updated_ms",
            params![Value::Object(stated).to_string(), now.0],
        )?;
        if let By::Asked(authority, _) = &by {
            audit(
                tx,
                Event::PolicyChanged,
                authority.actor(),
                None,
                authority.host_local(),
                Some(&format!("settings {names}")),
            )?;
        }
        let logs = was.storage.log_retention_secs != settings.storage.log_retention_secs;
        Ok((settings, installed, matches!(by, By::Waited(_)) || logs))
    })?;
    *store.settings.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(settings);
    reapply(store, &installed)?;
    if restamp {
        retention::reapply_all(store, &installed.0)?;
    }
    Ok(installed.0)
}

/// Puts the stored settings in force at a start: the limits that depend on the disk are sized anew.
pub fn start(store: &Store) -> Result<Deployment> {
    let (settings, total) = (store.settings(), store.disk_bytes());
    let installed = store
        .writer()
        .write(move |tx| install(tx, &settings, total))?;
    reapply(store, &installed)?;
    Ok(installed.0)
}

/// What an organization and a personal namespace may store on this disk while no quota is stated.
pub fn sized(store: &Store) -> (u64, u64) {
    retention::sized_quota(store.disk_bytes())
}

type Installed = (Deployment, Vec<String>);

fn install(tx: &Transaction<'_>, settings: &Settings, total: u64) -> Result<Installed> {
    let deployment = settings.storage.deployment(total);
    retention::install(tx, &deployment)?;
    let changed = retention::install_classes(tx, &deployment, &settings.storage.classes())?;
    Ok((deployment, changed))
}

/// Artifacts of a class whose age changed are stamped again in batches, each a transaction of its own.
fn reapply(store: &Store, (deployment, changed): &Installed) -> Result<()> {
    if changed.is_empty() {
        return Ok(());
    }
    let classes = store.read(retention::classes)?;
    for class in classes.classes.iter().filter(|c| changed.contains(&c.name)) {
        retention::finish_class_reapply(store, deployment, class)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::Durability;

    fn set(store: &Store, value: Value) -> Result<Deployment> {
        change(store, Authority::HostLocal, value, UnixMillis::now())
    }

    #[test]
    fn a_change_is_in_force_at_once_and_after_a_restart_and_null_takes_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.sqlite");
        let store = Store::open(&path, Durability::Normal).unwrap();
        assert_eq!(*store.settings(), Settings::default());
        let limits = set(
            &store,
            json!({
                "placement_order": "priority",
                "source_destinations": ["https://git.example.com"],
                "storage": { "tenant_quota_bytes": 5, "artifact_retention_secs": 86_400 },
            }),
        )
        .unwrap();
        assert_eq!(limits.tenant_quota_bytes, 5);
        assert_eq!(store.read(retention::installed).unwrap(), limits);
        let kept = store.read(retention::classes).unwrap();
        assert!(kept.classes.iter().all(|c| c.max_age_ms == 86_400_000));
        assert_eq!(store.settings().placement_order, PlacementOrder::Priority);
        drop(store);

        let store = Store::open(&path, Durability::Normal).unwrap();
        assert_eq!(store.settings().storage.tenant_quota_bytes, Some(5));
        set(
            &store,
            json!({ "placement_order": null, "storage": { "tenant_quota_bytes": null } }),
        )
        .unwrap();
        let settings = store.settings();
        assert_eq!(settings.placement_order, PlacementOrder::Fastest);
        assert_eq!(settings.storage.tenant_quota_bytes, None);
        assert_eq!(settings.storage.artifact_retention_secs, 86_400);
        assert_eq!(settings.source_destinations, ["https://git.example.com"]);
        let body: String = store
            .read(|c| Ok(c.query_row("SELECT body FROM settings", [], |r| r.get(0))?))
            .unwrap();
        assert!(!body.contains("placement_order"), "{body}");
    }

    #[test]
    fn the_hours_of_updates_go_past_midnight() {
        let open = |from_hour, to_hour| {
            let updates = Updates {
                mode: UpdateMode::Auto,
                from_hour,
                to_hour,
            };
            (0..24).filter(|h| updates.is_open(*h)).collect::<Vec<u8>>()
        };
        assert_eq!(open(2, 5), [2, 3, 4]);
        assert_eq!(open(22, 1), [0, 22, 23]);
        assert_eq!(open(4, 4).len(), 24);
    }

    #[test]
    fn what_cannot_be_in_force_is_refused_whole_and_names_the_setting() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("m.sqlite"), Durability::Normal).unwrap();
        for (bad, named) in [
            (json!({ "placement": "fastest" }), "unknown name"),
            (json!({ "placement_order": "random" }), "wrong type"),
            (json!({ "storage": { "reserve": 1 } }), "unknown name"),
            (
                json!({ "source_destinations": ["git.example.com"] }),
                "source_destinations",
            ),
            (
                json!({ "source_destinations": ["https://git.example.com/x"] }),
                "source_destinations",
            ),
            (
                json!({ "runners": { "classes": ["large"] } }),
                "runners.classes",
            ),
            (json!({ "runners": { "group_id": 0 } }), "runners.group_id"),
            (
                json!({ "backup": { "interval_secs": 299 } }),
                "backup.interval_secs",
            ),
            (json!({ "backup": { "keep": 0 } }), "backup.keep"),
            (
                json!({ "storage": { "soft_percent": 90, "hard_percent": 80 } }),
                "soft_percent",
            ),
            (
                json!({ "storage": { "log_retention_secs": 60 } }),
                "log_retention_secs",
            ),
            (
                json!({ "storage": { "run_artifact_bytes": 1 } }),
                "run_artifact_bytes",
            ),
            (
                json!({ "storage": { "source_fetch_bytes": 1 } }),
                "source_fetch_bytes",
            ),
            (json!({ "storage": { "quota_bytes": u64::MAX } }), "quotas"),
            (
                json!({ "updates": { "from_hour": 24 } }),
                "updates.from_hour",
            ),
            (json!({ "updates": { "mode": "always" } }), "wrong type"),
            (
                json!({ "auto_join": ["example.com", "example.com"] }),
                "listed earlier",
            ),
        ] {
            let mut bad = bad;
            if bad.get("auto_join").is_none() {
                bad["auto_join"] = json!(["a.example=a"]);
            }
            let error = set(&store, bad).unwrap_err();
            assert!(error.to_string().contains(named), "{named}: {error}");
        }
        assert_eq!(*store.settings(), Settings::default());
        let rules: i64 = store
            .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM auto_join_domains", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(rules, 0, "nothing of a refused change stays");
    }
}
