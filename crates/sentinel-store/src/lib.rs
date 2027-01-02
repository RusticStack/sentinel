//! The controller's metadata: SQLite in WAL mode, one thread that owns the only write connection and a small pool of
//! read-only connections.

pub mod actions_imports;
pub mod approvals;
pub mod artifacts;
pub mod auth;
pub mod auto_join;
pub mod backup;
pub mod bundle;
pub mod checks;
pub mod classes;
pub mod cleanup;
pub mod codec;
pub mod dispatch;
pub mod email;
pub mod failures;
pub mod feed;
pub mod forecast;
pub mod forge_repos;
pub mod github_app;
pub mod github_events;
pub mod github_members;
pub mod history;
pub mod idempotency;
pub mod intake;
pub mod job_tokens;
pub mod jobs;
pub mod known_sources;
pub mod lane;
pub mod local_auth;
pub mod locks;
pub mod logs;
pub mod lookup;
pub mod mfa;
pub mod notices;
pub mod oauth;
pub mod objects;
pub mod on_github;
pub mod operations;
pub mod organizations;
pub mod outcomes;
pub mod outputs;
pub mod overview;
pub mod poll;
pub mod provenance;
pub mod registration;
pub mod reseal;
pub mod retention;
pub mod runner;
pub mod runner_lease;
pub mod runs;
pub mod schedule;
pub mod schema;
pub mod secrets;
pub mod settings;
pub mod setup;
pub mod shorter;
pub mod sign_in;
pub mod skipped;
pub mod sources;
pub mod sources_forge;
pub mod space;
pub mod status;
pub mod sweep;
pub mod switch;
pub mod tenancy;
pub mod tokens;
pub mod touched;
pub mod updates;
pub mod upgrade;
mod usual;
pub mod views;
pub mod windows_images;
pub mod windows_key;
pub mod workers;
pub mod workflows;

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

pub use rusqlite::Connection;
pub use rusqlite::Transaction;
use rusqlite::{OpenFlags, OptionalExtension, TransactionBehavior};

#[derive(Debug)]
pub enum Error {
    Sqlite(rusqlite::Error),
    Conflict,
    /// A named external resource a job needs is held by another job's live attempt.
    Locked,
    NotFound,
    Forbidden,
    StepUpRequired,
    InvalidInput(&'static str),
    Transition(sentinel_core::TransitionError),
    Corrupt(&'static str),
    Spec(sentinel_pipeline::run::SpecError),
    /// Refused before anything ran, so a retry is safe.
    WriterUnavailable,
    /// No answer within [`WRITE_WAIT`]: the work is still queued or running and may yet commit.
    WriteAmbiguous,
    WriterPanicked,
    Overloaded,
    AlreadyOwned,
    Unresolved,
    StorageFull,
    QuotaExceeded,
    IdempotencyMismatch,
    Io(std::io::Error),
    MigrationFailed {
        from: u32,
        migration: u32,
        cause: String,
    },
    /// A newer release migrated the database, and an older one cannot run on the result.
    SchemaNewer {
        database: u32,
        binary: u32,
    },
    /// The database has the number of a schema this build knows, and another schema.
    SchemaDiffers {
        database: u32,
    },
    /// The file is not a database a release of Sentinel made.
    SchemaForeign,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "sqlite: {e}"),
            Self::Conflict => f.write_str("concurrent modification; retry from a fresh read"),
            Self::Locked => f.write_str("external resource held by another job"),
            Self::NotFound => f.write_str("not found"),
            Self::Forbidden => f.write_str("forbidden"),
            Self::StepUpRequired => f.write_str("step-up required"),
            Self::InvalidInput(what) => write!(f, "invalid {what}"),
            Self::Transition(e) => write!(f, "transition rejected: {e:?}"),
            Self::Corrupt(what) => write!(f, "corrupt {what}"),
            Self::Spec(e) => write!(f, "run spec: {e:?}"),
            Self::WriterUnavailable => f.write_str("writer unavailable"),
            Self::WriteAmbiguous => f.write_str("write outcome unknown; re-read before retrying"),
            Self::WriterPanicked => f.write_str("write closure panicked; transaction rolled back"),
            Self::Overloaded => f.write_str("reader pool exhausted"),
            Self::AlreadyOwned => f.write_str("database is owned by another process"),
            Self::Unresolved => f.write_str("image digest and platform not yet resolved"),
            Self::StorageFull => f.write_str("storage admission refused: disk below watermark"),
            Self::QuotaExceeded => f.write_str("tenant storage quota exceeded"),
            Self::IdempotencyMismatch => {
                f.write_str("idempotency key reused for a different request")
            }
            Self::Io(e) => write!(f, "io: {e}"),
            Self::MigrationFailed {
                from,
                migration,
                cause,
            } => write!(
                f,
                "upgrading the database from schema {from} failed at migration {migration}: {cause}; it is still at schema {from}, so the previous release can start again"
            ),
            Self::SchemaNewer { database, binary } => write!(
                f,
                "the database is at schema {database} and this build reads up to {binary}; start the release that upgraded it, or restore the copy taken before that upgrade (metadata.sqlite.vNNN) or a backup"
            ),
            Self::SchemaDiffers { database } => write!(
                f,
                "the database was made by a development build whose schema {database} is not the one this build has; go on with that build, or start with an empty data directory"
            ),
            Self::SchemaForeign => f.write_str(
                "the database was not made by a release of Sentinel (development builds from before the first release format cannot be upgraded); start with an empty data directory",
            ),
        }
    }
}
impl std::error::Error for Error {}

impl Error {
    pub fn is_transient(&self) -> bool {
        match self {
            Self::WriterUnavailable | Self::WriteAmbiguous | Self::Overloaded => true,
            Self::Sqlite(rusqlite::Error::SqliteFailure(failure, _)) => matches!(
                failure.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ),
            _ => false,
        }
    }

    /// The error comes from the content of one stored row (a value that is not the type its column
    /// promises, a malformed identifier), not from the database as a whole: retrying the same row can only
    /// fail the same way, while other rows are unaffected. A fault of the database itself (I/O, a full or
    /// read-only disk, a corrupt file) is not row-specific.
    pub fn is_row_specific(&self) -> bool {
        matches!(
            self,
            Self::Corrupt(_)
                | Self::Sqlite(
                    rusqlite::Error::InvalidColumnType(..)
                        | rusqlite::Error::FromSqlConversionFailure(..)
                        | rusqlite::Error::IntegralValueOutOfRange(..)
                )
        )
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Conflict => "conflict",
            Self::Locked => "locked",
            Self::NotFound => "not_found",
            Self::Forbidden => "forbidden",
            Self::StepUpRequired => "step_up_required",
            Self::InvalidInput(_) => "invalid_input",
            Self::Transition(_) => "transition",
            Self::Corrupt(_) => "corrupt",
            Self::Spec(_) => "spec",
            Self::WriterUnavailable => "writer_unavailable",
            Self::WriteAmbiguous => "write_ambiguous",
            Self::WriterPanicked => "writer_panicked",
            Self::Overloaded => "overloaded",
            Self::AlreadyOwned => "already_owned",
            Self::Unresolved => "unresolved",
            Self::StorageFull => "storage_full",
            Self::QuotaExceeded => "quota_exceeded",
            Self::IdempotencyMismatch => "idempotency_mismatch",
            Self::Io(_) => "io",
            Self::MigrationFailed { .. } => "migration_failed",
            Self::SchemaNewer { .. } => "schema_newer",
            Self::SchemaDiffers { .. } => "schema_differs",
            Self::SchemaForeign => "schema_foreign",
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<sentinel_core::TransitionError> for Error {
    fn from(e: sentinel_core::TransitionError) -> Self {
        Self::Transition(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Only Full is safe for state transitions; Normal is for replayable data and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    Full,
    Normal,
}

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Prepared statements one connection keeps. One job's life with the passes beside it uses 56 distinct ones on the writer
/// and 39 on a reader (`sentinel-bench store`); a cache they do not fit in compiles most of them again
/// every time. The rest is room for what sign-in, intake, retention and the interface run on the same connections.
const STATEMENT_CACHE: usize = 128;

fn configure(conn: &Connection, durability: Durability) -> Result<()> {
    conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let sync = match durability {
        Durability::Full => "FULL",
        Durability::Normal => "NORMAL",
    };
    conn.execute_batch(&format!(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous={sync}; PRAGMA foreign_keys=ON;
         PRAGMA temp_store=MEMORY;"
    ))?;
    register_functions(conn)
}

/// Readers need these too: explaining why a job waits runs placement's own statements, and a statement that names an
/// unknown function does not prepare.
pub fn register_functions(conn: &Connection) -> Result<()> {
    use rusqlite::functions::FunctionFlags;
    conn.create_scalar_function(
        "sentinel_labels_subset",
        2,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let job = ctx.get_raw(0).as_blob_or_null()?.unwrap_or_default();
            let worker = ctx.get_raw(1).as_blob_or_null()?.unwrap_or_default();
            Ok(dispatch::labels_subset(job, worker))
        },
    )?;
    Ok(())
}

/// Brings an open database to the newest schema, or leaves it as it is.
pub fn migrate(conn: &mut Connection) -> Result<()> {
    apply(conn, schema::MIGRATIONS)
}

fn apply(conn: &mut Connection, migrations: &[&str]) -> Result<()> {
    let binary = migrations.len() as u32;
    let database = schema::version(conn)?;
    if database > binary {
        return Err(Error::SchemaNewer { database, binary });
    }
    if database == binary {
        return Ok(());
    }
    // SQLite changes a table by rebuilding it, and with foreign keys on, dropping the old one deletes what refers to it. The
    // setting cannot change inside a transaction.
    let enforced: bool = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
    conn.execute_batch("PRAGMA foreign_keys=OFF")?;
    let applied = apply_all(conn, database, migrations);
    if enforced {
        conn.execute_batch("PRAGMA foreign_keys=ON")?;
    }
    applied
}

fn apply_all(conn: &mut Connection, database: u32, migrations: &[&str]) -> Result<()> {
    let binary = migrations.len() as u32;
    // All of them or none: the previous release cannot read a schema between its own and the new one.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (migration, sql) in (1u32..).zip(migrations).skip(database as usize) {
        tx.execute_batch(sql)
            .map_err(|cause| Error::MigrationFailed {
                from: database,
                migration,
                cause: cause.to_string(),
            })?;
    }
    let orphans: Option<String> = tx
        .query_row(
            "SELECT \"table\" || ' refers to ' || parent FROM pragma_foreign_key_check LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(orphans) = orphans {
        return Err(Error::MigrationFailed {
            from: database,
            migration: binary,
            cause: format!("a row of {orphans} and finds nothing there"),
        });
    }
    tx.execute_batch(&format!(
        "PRAGMA application_id = {}; PRAGMA user_version = {binary};",
        schema::APPLICATION_ID
    ))?;
    tx.commit()?;
    Ok(())
}

type Job = Box<dyn FnOnce(&mut Connection, &Told) + Send>;

/// Who hears of a commit, and what the open transaction has for them.
struct Told {
    changes: Arc<Changes>,
    touched: Arc<touched::Touched>,
    noted: touched::Noted,
    leases: Arc<dispatch::Leases>,
    noted_leases: dispatch::NotedLeases,
}

/// What the writer thread takes from its queue: one unit of work, or the end of the queue. A stop
/// travels behind the work already queued, so a drain finishes that work before the thread exits.
enum Message {
    Run(Job),
    Stop,
}

/// What [`Changes::watch`] calls.
pub type Wake = dyn Fn() + Send + Sync;

#[derive(Default)]
pub struct Changes {
    generation: AtomicU64,
    waiters: AtomicUsize,
    lock: Mutex<()>,
    cv: Condvar,
    armed: AtomicBool,
    watchers: Mutex<Vec<Weak<Wake>>>,
}

impl Changes {
    /// Has `wake` called at the first change after each [`Changes::arm`], for as long as the caller keeps it. It runs
    /// on the thread that made the change, so it must not block.
    pub fn watch(&self, wake: &Arc<Wake>) {
        let mut watchers = self.watchers.lock().unwrap_or_else(|p| p.into_inner());
        watchers.retain(|w| w.strong_count() > 0);
        watchers.push(Arc::downgrade(wake));
    }

    /// Asks for one wake at the next change and returns the generation now: a caller that sees a newer one than it
    /// handled must not go to sleep.
    pub fn arm(&self) -> u64 {
        self.armed.store(true, Ordering::SeqCst);
        self.generation()
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub fn wait_past(&self, seen: u64, deadline: Instant) -> u64 {
        // Register before reading the generation: committed() checks waiters after bumping it, so no wakeup is lost.
        self.waiters.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let generation = loop {
            let now = self.generation.load(Ordering::SeqCst);
            if now != seen {
                break now;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break now;
            }
            guard = self
                .cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        };
        drop(guard);
        self.waiters.fetch_sub(1, Ordering::SeqCst);
        generation
    }

    pub fn nudge(&self) {
        self.committed();
    }

    #[inline]
    fn committed(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if self.waiters.load(Ordering::SeqCst) != 0 {
            let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            self.cv.notify_all();
        }
        if self.armed.load(Ordering::SeqCst) && self.armed.swap(false, Ordering::SeqCst) {
            let watchers = self.watchers.lock().unwrap_or_else(|p| p.into_inner());
            for wake in watchers.iter().filter_map(Weak::upgrade) {
                wake();
            }
        }
    }
}

pub const READER_LIMIT: usize = 8;
pub const READ_ADMISSION: Duration = Duration::from_secs(2);
pub const WRITE_WAIT: Duration = Duration::from_secs(10);
/// The same [while the process starts](Store::starting). `examples/sentinel-server.service` gives the start half an
/// hour.
const START_WAIT: Duration = Duration::from_secs(600);

pub const WRITER_QUEUE: usize = 256;

pub const METADATA_FILE: &str = "metadata.sqlite";

pub const MASTER_KEY_FILE: &str = "master.key";

fn lock_path(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

pub struct Writer {
    sender: SyncSender<Message>,
    /// Held behind a lock so a drain can join the thread through `&self`: the store is shared, and
    /// a shutdown must not require that no other handle is alive.
    thread: Mutex<Option<thread::JoinHandle<()>>>,
    /// Set by a drain before it queues the stop, so work submitted afterwards is refused instead of
    /// queueing behind a stop that will never consume it.
    stopping: AtomicBool,
    starting: AtomicBool,
    drained: Arc<(Mutex<bool>, Condvar)>,
    changes: Arc<Changes>,
    touched: Arc<touched::Touched>,
    leases: Arc<dispatch::Leases>,
}

impl Writer {
    fn start(mut conn: Connection, capacity: usize) -> Result<Writer> {
        let noted = touched::Noted::install(&conn)?;
        let noted_leases = dispatch::NotedLeases::install(&conn)?;
        let leases = Arc::new(dispatch::Leases::load(&conn)?);
        let (sender, receiver) = mpsc::sync_channel::<Message>(capacity);
        let drained = Arc::new((Mutex::new(false), Condvar::new()));
        let signal = Arc::clone(&drained);
        let changes = Arc::new(Changes::default());
        let touched = Arc::new(touched::Touched::default());
        let told = Told {
            changes: Arc::clone(&changes),
            touched: Arc::clone(&touched),
            noted,
            leases: Arc::clone(&leases),
            noted_leases,
        };
        let thread = sentinel_core::vital::spawn("sentinel-store-writer", move || {
            for message in receiver {
                match message {
                    Message::Run(job) => job(&mut conn, &told),
                    Message::Stop => break,
                }
            }
            let (flag, wake) = &*signal;
            *flag.lock().unwrap_or_else(|p| p.into_inner()) = true;
            wake.notify_all();
        })
        .expect("spawn writer thread");
        Ok(Writer {
            sender,
            thread: Mutex::new(Some(thread)),
            stopping: AtomicBool::new(false),
            starting: AtomicBool::new(false),
            drained,
            changes,
            touched,
            leases,
        })
    }

    /// `Ok` means committed, and with [`Durability::Full`] also synced to disk: worker acknowledgements, lease grants and
    /// cancels are answered on the strength of it.
    pub fn write<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
    {
        self.raw(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let value = f(&tx)?;
            tx.commit()?;
            Ok(value)
        })
    }

    pub fn raw<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let (reply, done) = mpsc::sync_channel::<Result<T>>(1);
        let job: Job = Box::new(move |conn, told| {
            let before = conn.total_changes();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(conn)))
                .unwrap_or(Err(Error::WriterPanicked));
            // Before the reply: a caller must never see a lease or a generation older than its own write.
            told.noted_leases.settle(result.is_ok(), &told.leases);
            told.noted.settle(result.is_ok(), &told.touched);
            if result.is_ok() && conn.total_changes() != before {
                told.changes.committed();
            }
            let _ = reply.send(result);
        });
        if self.stopping.load(Ordering::Acquire) {
            return Err(Error::WriterUnavailable);
        }
        let wait = if self.starting.load(Ordering::Relaxed) {
            START_WAIT
        } else {
            WRITE_WAIT
        };
        match self.sender.try_send(Message::Run(job)) {
            Ok(()) => match done.recv_timeout(wait) {
                Ok(result) => result,
                Err(RecvTimeoutError::Timeout) => Err(Error::WriteAmbiguous),
                Err(RecvTimeoutError::Disconnected) => Err(Error::WriterUnavailable),
            },
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                Err(Error::WriterUnavailable)
            }
        }
    }

    /// Ends the writer through a shared handle: refuse new work, queue the stop behind the work
    /// already queued, and wait for the thread to finish it. The store is shared by every lane and
    /// session, so a drain cannot wait for exclusive ownership — an outstanding handle must not turn
    /// a clean stop into a stall.
    fn drain(&self, timeout: Duration) -> bool {
        self.stopping.store(true, Ordering::Release);
        let deadline = Instant::now() + timeout;
        let mut stop = Message::Stop;
        loop {
            match self.sender.try_send(stop) {
                Ok(()) => break,
                // The queue is full of work the writer is still taking: wait for room, which
                // arrives because nothing new may be queued now.
                Err(TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    stop = returned;
                    thread::sleep(Duration::from_millis(1));
                }
                Err(TrySendError::Disconnected(_)) => break,
            }
        }
        let (flag, wake) = &*self.drained;
        let guard = flag.lock().unwrap_or_else(|p| p.into_inner());
        let (guard, _) = wake
            .wait_timeout_while(
                guard,
                deadline.saturating_duration_since(Instant::now()),
                |done| !*done,
            )
            .unwrap_or_else(|p| p.into_inner());
        let drained = *guard;
        drop(guard);
        if drained && let Some(t) = self.thread.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = t.join();
        }
        drained
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.drain(WRITE_WAIT);
    }
}

struct Readers {
    idle: Vec<Connection>,
    open: usize,
}

pub struct Store {
    path: PathBuf,
    durability: Durability,
    /// A registered SQLite VFS every connection opens through; `None` is SQLite's default. Only fault-injection
    /// tests set it.
    vfs: Option<String>,
    writer: Writer,
    readers: Mutex<Readers>,
    freed: Condvar,
    /// The lock file that makes this process the database's only owner. Behind a lock so a
    /// shutdown can give it up through a shared handle: a drained store releases ownership, and a
    /// stalled one keeps it.
    owner: Mutex<Option<std::fs::File>>,
    settings: RwLock<Arc<settings::Settings>>,
    changing: Mutex<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    Drained,
    Stalled,
}

impl Store {
    /// Copies on a connection of its own, so a large database does not hold the writer for as long as the copy takes.
    pub fn snapshot_into(&self, dest: &Path) -> Result<()> {
        let dest = dest
            .to_str()
            .ok_or(Error::InvalidInput("snapshot path must be UTF-8"))?
            .to_owned();
        let conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute("VACUUM INTO ?1", [dest])?;
        Ok(())
    }

    pub fn metadata_bytes(&self) -> u64 {
        let mut wal = self.path.clone().into_os_string();
        wal.push("-wal");
        [self.path.as_path(), Path::new(&wal)]
            .into_iter()
            .filter_map(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .sum()
    }

    pub fn open(path: impl AsRef<Path>, durability: Durability) -> Result<Store> {
        Self::open_through(path.as_ref(), durability, None)
    }

    /// Opens through a SQLite VFS the caller registered by name, with every other setting identical to [`Store::open`].
    /// It exists so the power-loss tests can interpose a file layer that records writes and syncs and discards what
    /// was never synced; production code uses [`Store::open`].
    pub fn open_on_vfs(path: impl AsRef<Path>, durability: Durability, vfs: &str) -> Result<Store> {
        Self::open_through(path.as_ref(), durability, Some(vfs))
    }

    fn open_through(path: &Path, durability: Durability, vfs: Option<&str>) -> Result<Store> {
        Self::open_owned(path, durability, vfs, Self::own(path)?, schema::MIGRATIONS)
    }

    /// Takes the lock that makes this process the database's only owner. Whatever changes the database or the files beside
    /// it holds the lock first.
    fn own(path: &Path) -> Result<std::fs::File> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(Error::Io)?;
        }
        let owner = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path(path))
            .map_err(Error::Io)?;
        match owner.try_lock() {
            Ok(()) => Ok(owner),
            Err(std::fs::TryLockError::WouldBlock) => Err(Error::AlreadyOwned),
            Err(std::fs::TryLockError::Error(e)) => Err(Error::Io(e)),
        }
    }

    fn open_owned(
        path: &Path,
        durability: Durability,
        vfs: Option<&str>,
        owner: std::fs::File,
        migrations: &[&str],
    ) -> Result<Store> {
        let path = path.to_path_buf();
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut conn = match vfs {
            Some(vfs) => Connection::open_with_flags_and_vfs(&path, flags, vfs)?,
            None => Connection::open_with_flags(&path, flags)?,
        };
        configure(&conn, durability)?;
        apply(&mut conn, migrations)?;
        let settings = settings::load(&conn)?;
        Ok(Store {
            path,
            durability,
            vfs: vfs.map(str::to_owned),
            writer: Writer::start(conn, WRITER_QUEUE)?,
            readers: Mutex::new(Readers {
                idle: Vec::new(),
                open: 0,
            }),
            freed: Condvar::new(),
            owner: Mutex::new(Some(owner)),
            settings: RwLock::new(Arc::new(settings)),
            changing: Mutex::new(()),
        })
    }

    /// What the administrators decided, as it is in force now ([`settings::change`] changes it).
    pub fn settings(&self) -> Arc<settings::Settings> {
        Arc::clone(&self.settings.read().unwrap_or_else(|p| p.into_inner()))
    }

    /// The size of the file system the database is on; 0 when it cannot be measured.
    fn disk_bytes(&self) -> u64 {
        self.path
            .parent()
            .and_then(|dir| space::total_bytes(dir).ok())
            .unwrap_or(0)
    }

    pub fn writer(&self) -> &Writer {
        &self.writer
    }

    /// While a process starts nobody waits for an answer, and the start would end over a write that only takes long.
    pub fn starting(&self, yes: bool) {
        self.writer.starting.store(yes, Ordering::Relaxed);
    }

    pub fn changes(&self) -> &Changes {
        &self.writer.changes
    }

    pub fn leases(&self) -> &Arc<dispatch::Leases> {
        &self.writer.leases
    }

    pub fn touched(&self) -> &touched::Touched {
        &self.writer.touched
    }

    /// [`Store::read`] for what can take seconds: it is given up as soon as `unwanted` says that nobody waits for it, and then
    /// fails like any broken read. Asked every few milliseconds, on this thread.
    pub fn read_unless<T>(
        &self,
        unwanted: impl FnMut() -> bool + Send + 'static,
        f: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        const STEPS: std::ffi::c_int = 100_000;
        self.borrow(|conn| {
            conn.progress_handler(STEPS, Some(unwanted))?;
            // The connection goes on to others, also after a panic in `f`.
            let conn = std::mem::DropGuard::new(conn, |conn| {
                let _ = conn.progress_handler(STEPS, None::<fn() -> bool>);
            });
            f(&conn)
        })
    }

    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.borrow(|conn| f(conn))
    }

    fn borrow<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let mut conn = self.admit()?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut conn)));
        self.readers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .idle
            .push(conn);
        self.freed.notify_one();
        match result {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    fn admit(&self) -> Result<Connection> {
        let mut pool = self.readers.lock().unwrap_or_else(|p| p.into_inner());
        let deadline = std::time::Instant::now() + READ_ADMISSION;
        loop {
            if let Some(conn) = pool.idle.pop() {
                return Ok(conn);
            }
            if pool.open < READER_LIMIT {
                pool.open += 1;
                drop(pool);
                return self.open_reader().inspect_err(|_| {
                    self.readers.lock().unwrap_or_else(|p| p.into_inner()).open -= 1;
                    self.freed.notify_one();
                });
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(Error::Overloaded);
            }
            let (guard, _) = self
                .freed
                .wait_timeout(pool, remaining)
                .unwrap_or_else(|p| p.into_inner());
            pool = guard;
        }
    }

    fn open_reader(&self) -> Result<Connection> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let c = match &self.vfs {
            Some(vfs) => Connection::open_with_flags_and_vfs(&self.path, flags, vfs.as_str())?,
            None => Connection::open_with_flags(&self.path, flags)?,
        };
        configure(&c, self.durability)?;
        c.execute_batch("PRAGMA query_only=ON")?;
        Ok(c)
    }

    pub fn shutdown(&self, timeout: Duration) -> Shutdown {
        let owner = self.owner.lock().unwrap_or_else(|p| p.into_inner()).take();
        if self.writer.drain(timeout) {
            drop(owner);
            return Shutdown::Drained;
        }
        // Unfinished work still runs here, and a second controller must not open the database
        // beneath it: the lock file outlives this call.
        std::mem::forget(owner);
        Shutdown::Stalled
    }

    pub fn checkpoint(&self) -> Result<Checkpointed> {
        self.writer.raw(|conn| {
            conn.busy_timeout(CHECKPOINT_BUDGET)?;
            let outcome = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            });
            conn.busy_timeout(BUSY_TIMEOUT)?;
            match outcome {
                Ok(0) => Ok(Checkpointed::Complete),
                Ok(_) => Ok(Checkpointed::Partial),
                Err(rusqlite::Error::SqliteFailure(failure, _))
                    if matches!(
                        failure.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) =>
                {
                    Ok(Checkpointed::Partial)
                }
                Err(e) => Err(e.into()),
            }
        })
    }
}

/// How long a checkpoint waits for readers. It holds the only writer meanwhile.
pub const CHECKPOINT_BUDGET: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checkpointed {
    Complete,
    Partial,
}

#[cfg(test)]
mod transient_tests {
    use super::Error;

    #[test]
    fn only_unavailability_is_transient() {
        for error in [
            Error::WriterUnavailable,
            Error::WriteAmbiguous,
            Error::Overloaded,
        ] {
            assert!(error.is_transient(), "{}", error.kind());
        }
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            None,
        );
        assert!(Error::Sqlite(busy).is_transient());
        let constraint = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
            None,
        );
        for error in [
            Error::Conflict,
            Error::NotFound,
            Error::Forbidden,
            Error::WriterPanicked,
            Error::Corrupt("x"),
            Error::Sqlite(constraint),
        ] {
            assert!(!error.is_transient(), "{}", error.kind());
        }
    }
}
