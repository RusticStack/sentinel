//! `sentinel admin`: administration by whoever owns the machine the controller is on.
//!
//! A command does the same thing in two places. While the controller runs it owns the database, so the command is sent to
//! it ([`socket`]) and carried out there; without one this process opens the data directory itself. Either way it is
//! [`carry_out`] on a [`Host`].

mod accounts;
mod data;
mod deployment;
mod github;
pub mod socket;
mod sources;
mod storage;
mod updates;
mod windows;

use std::{
    io::IsTerminal,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use sentinel_core::{RepoId, TenantId, UnixMillis, UserId, auth::Role};
use sentinel_store::{Durability, METADATA_FILE, Store, email, lookup, objects::Objects, settings};

use crate::cli::{
    AdminArgs, AdminCommand, BackupCommand, GithubArgs, GithubCommand, SourceArgs, SourceCommand,
    UpgradeCommand, WindowsArgs, WindowsCommand,
};

pub struct Error {
    pub message: String,
}

fn fail(message: impl Into<String>) -> Error {
    Error {
        message: message.into(),
    }
}

/// Where a line goes. Secrets go to `Out` alone, so that a shell can redirect them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Out,
    Err,
}

type Say = Box<dyn Fn(Stream, &str) + Send + Sync>;

/// What a command works on.
pub struct Host {
    data_dir: PathBuf,
    store: Arc<Store>,
    objects: Arc<Objects>,
    /// The GitHub Apps a running controller has in force, and what to tell when there is another.
    apps: Option<(sentinel_github::apps::Apps, sentinel_api::OnActivate)>,
    /// What came on standard input, for a command that takes something there.
    input: Vec<u8>,
    /// Where the key file goes before it changes, for the commands that change it.
    key_backup: std::sync::Mutex<Option<sentinel_auth::sealed::KeyBackup>>,
    say: Say,
}

impl Drop for Host {
    fn drop(&mut self) {
        sentinel_auth::secret::wipe(&mut self.input);
    }
}

impl Host {
    fn line(&self, stream: Stream, text: std::fmt::Arguments<'_>) {
        let mut text = format!("{text}\n");
        (self.say)(stream, &text);
        sentinel_auth::secret::wipe_string(&mut text);
    }

    fn key(&self) -> Result<Arc<sentinel_auth::sealed::Key>, Error> {
        crate::master_key::open(&self.data_dir, &self.store)
            .map(Arc::new)
            .map_err(fail)
    }
}

macro_rules! out {
    ($host:expr, $($arg:tt)*) => { $host.line($crate::admin::Stream::Out, format_args!($($arg)*)) };
}
macro_rules! note {
    ($host:expr, $($arg:tt)*) => { $host.line($crate::admin::Stream::Err, format_args!($($arg)*)) };
}
use {note, out};

/// The answer is empty when the controller has said what went wrong.
pub fn run(args: AdminArgs) -> Result<(), Error> {
    let data_dir = &args.data_dir;
    if !data_dir.is_absolute() {
        return Err(fail("--data-dir must be an absolute path"));
    }
    if let AdminCommand::Backup(backup) = &args.command {
        match &backup.command {
            BackupCommand::List { dir } => return data::backup_list(dir),
            BackupCommand::Verify { dir, id } => return data::backup_verify(dir, id.as_deref()),
            BackupCommand::Create { .. } => {}
        }
    }
    let owner = Owner::of(data_dir)?;
    // What the owner may not be able to open is opened here, and nothing in the data directory is.
    let restoring = match &args.command {
        AdminCommand::Restore { from, id, key } => Some(data::restoring(
            from,
            id.as_deref(),
            key.as_deref(),
            owner.as_ref(),
        )?),
        _ => None,
    };
    let key_backup = match &args.command {
        AdminCommand::Key(args) => data::key_backup(data_dir, args)?,
        _ => None,
    };
    if let Some(owner) = owner {
        owner.become_for_good(data_dir)?;
    }
    match &args.command {
        AdminCommand::Restore { .. } => {
            return restoring.map_or(Ok(()), |restoring| data::restore(&restoring, data_dir));
        }
        // Both only read files, so they can judge a data directory whose controller is another release.
        AdminCommand::Upgrade {
            command: UpgradeCommand::Check,
        } => return data::upgrade_check(data_dir),
        AdminCommand::Diagnostics { integrity } => {
            return data::diagnostics(data_dir, *integrity);
        }
        _ => {}
    }
    let input = input(&args.command)?;
    let offline = matches!(&args.command, AdminCommand::Key(_));
    if !offline && let Some(answer) = socket::ask(data_dir, &input) {
        return answer;
    }
    let store = open(
        data_dir,
        matches!(&args.command, AdminCommand::Bootstrap { .. }),
    )?;
    let objects = Objects::open(data_dir)
        .map_err(|error| fail(format!("cannot open the object store: {error}")))?;
    let limits = settings::start(&store)
        .map_err(|error| fail(format!("cannot read the settings: {error}")))?;
    objects.set_deployment(limits);
    carry_out(
        &args.command,
        &Host {
            data_dir: data_dir.clone(),
            store: Arc::new(store),
            objects: Arc::new(objects),
            apps: None,
            input,
            key_backup: key_backup.into(),
            say: Box::new(|stream, text| match stream {
                Stream::Out => sentinel::client::stdout_fmt(format_args!("{text}")),
                Stream::Err => eprint!("{text}"),
            }),
        },
    )
}

/// Whether a running controller can carry the command out.
fn takes(command: &AdminCommand) -> bool {
    !matches!(
        command,
        AdminCommand::Restore { .. }
            | AdminCommand::Upgrade { .. }
            | AdminCommand::Diagnostics { .. }
            | AdminCommand::Key(_)
    )
}

fn carry_out(command: &AdminCommand, host: &Host) -> Result<(), Error> {
    let now = UnixMillis::now();
    match command {
        AdminCommand::Bootstrap {
            username,
            display_name,
        } => accounts::bootstrap(host, username, display_name, now),
        AdminCommand::Recover { username } => accounts::recover(host, username, now),
        AdminCommand::Status => accounts::status(host, now),
        AdminCommand::Token(args) => accounts::token(host, args, now),
        AdminCommand::Identity(args) => accounts::identity(host, args, now),
        AdminCommand::OauthClient(args) => accounts::oauth_client(host, args, now),
        AdminCommand::Invite(args) => accounts::invite(host, args, now),
        AdminCommand::Account(args) => accounts::account(host, args, now),
        AdminCommand::Mfa(args) => accounts::second_factor(host, args, now),
        AdminCommand::Session(args) => accounts::session(host, args, now),
        AdminCommand::Policy(args) => deployment::policy(host, args, now),
        AdminCommand::Settings(args) => deployment::settings(host, args, now),
        AdminCommand::Tenant(args) => deployment::tenant(host, args, now),
        AdminCommand::Pool(args) => deployment::pool(host, args, now),
        AdminCommand::Worker(args) => deployment::worker(host, args, now),
        AdminCommand::Storage(args) => storage::storage(host, args, now),
        AdminCommand::Windows(args) => windows::windows(host, args, now),
        AdminCommand::Updates(args) => updates::updates(host, &args.command, now),
        AdminCommand::Source(args) => sources::source(host, args, now),
        AdminCommand::Github(args) => github::github(host, args, now),
        AdminCommand::Schedule(args) => sources::schedule(host, args, now),
        AdminCommand::Intake(args) => sources::intake(host, args),
        AdminCommand::Objects(args) => data::objects(host, args),
        AdminCommand::Backup(args) => match &args.command {
            BackupCommand::Create { to } => data::backup_create(host, to),
            BackupCommand::List { .. } | BackupCommand::Verify { .. } => Err(elsewhere()),
        },
        AdminCommand::Key(args) => data::key(host, args),
        AdminCommand::Restore { .. }
        | AdminCommand::Upgrade { .. }
        | AdminCommand::Diagnostics { .. } => Err(elsewhere()),
    }
}

fn elsewhere() -> Error {
    fail("this command reads files and needs no controller")
}

/// Reads standard input for the commands that take something there.
fn input(command: &AdminCommand) -> Result<Vec<u8>, Error> {
    match command {
        AdminCommand::Bootstrap { .. } | AdminCommand::Recover { .. } => read_password(),
        AdminCommand::Source(SourceArgs {
            command: SourceCommand::Bind { .. },
            ..
        }) => sentinel::bounded::read(
            std::io::stdin().lock(),
            sentinel_protocol::source::MAX_SOURCE_BYTES as u64,
        )
        .map_err(|error| {
            fail(format!(
                "cannot read the binding from standard input: {error}"
            ))
        }),
        AdminCommand::Github(GithubArgs {
            command: GithubCommand::Add { .. },
        }) => sentinel::bounded::read(std::io::stdin().lock(), github::MAX_INPUT_BYTES).map_err(
            |error| {
                fail(format!(
                    "cannot read the GitHub App from standard input: {error}"
                ))
            },
        ),
        AdminCommand::Windows(WindowsArgs {
            command: WindowsCommand::SetKey { .. },
        }) => sentinel::bounded::read(std::io::stdin().lock(), windows::MAX_INPUT_BYTES).map_err(
            |error| {
                fail(format!(
                    "cannot read the product key from standard input: {error}"
                ))
            },
        ),
        _ => Ok(Vec::new()),
    }
}

fn read_password() -> Result<Vec<u8>, Error> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(fail(
            "read the password from standard input, for example: sentinel admin bootstrap ... < secret-file",
        ));
    }
    // Bounded: an endless source such as /dev/zero is refused, not buffered.
    let limit = sentinel_auth::password::MAX_LEN as u64 + 2;
    let mut password = match sentinel::bounded::read(stdin.lock(), limit) {
        Ok(bytes) => bytes,
        Err(sentinel::bounded::ReadError::TooLarge { .. }) => {
            return Err(fail(format!(
                "the password on standard input is longer than {} bytes",
                sentinel_auth::password::MAX_LEN
            )));
        }
        Err(error) => {
            return Err(fail(format!(
                "cannot read the password from standard input: {error}"
            )));
        }
    };
    if password.last() == Some(&b'\n') {
        password.pop();
        if password.last() == Some(&b'\r') {
            password.pop();
        }
    }
    if password.is_empty() {
        return Err(fail("no password was supplied on standard input"));
    }
    Ok(password)
}

/// The account that owns the data directory, when root runs the command.
///
/// Root does not write there: a file it made would lock the controller out, and the account could put a link in its way.
/// So the process becomes the owner before it touches anything in the directory.
#[derive(Clone, Copy, Debug)]
struct Owner {
    uid: u32,
    gid: u32,
}

impl Owner {
    fn of(data_dir: &Path) -> Result<Option<Owner>, Error> {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return Ok(None);
        }
        let shown = data_dir.display();
        let unread = |error| fail(format!("cannot look at {shown}: {error}"));
        let real = std::fs::canonicalize(data_dir).map_err(unread)?;
        // Whoever can write above it could put another directory there, and so choose whom root becomes.
        for above in real.ancestors().skip(1) {
            let meta = std::fs::metadata(above).map_err(unread)?;
            if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(fail(format!(
                    "{} can be changed by others than root, so {shown} could be exchanged; run the command as the account the controller runs as",
                    above.display()
                )));
            }
        }
        let meta = std::fs::metadata(&real).map_err(unread)?;
        if meta.uid() == 0 {
            return Err(fail(format!(
                "{shown} belongs to root, but the controller does not run as root; give it to the controller's account first, with `chown -R sentinel-server: {shown}` on an installed controller"
            )));
        }
        Ok(Some(Owner {
            uid: meta.uid(),
            gid: meta.gid(),
        }))
    }

    fn become_for_good(self, data_dir: &Path) -> Result<(), Error> {
        // SAFETY: plain system calls on this process, which has one thread; a null list of zero groups is valid. The
        // user goes last, because it takes away the right to change the rest; from root it sets the saved one too.
        let done = unsafe {
            libc::setgroups(0, std::ptr::null()) == 0
                && libc::setgid(self.gid) == 0
                && libc::setuid(self.uid) == 0
        };
        if done {
            return Ok(());
        }
        Err(fail(format!(
            "cannot act as the owner of {}: {}",
            data_dir.display(),
            std::io::Error::last_os_error()
        )))
    }
}

fn open(data_dir: &Path, create: bool) -> Result<Store, Error> {
    let path = data_dir.join(METADATA_FILE);
    if !create && !path.exists() {
        return Err(fail(format!(
            "no controller database at {}",
            path.display()
        )));
    }
    let (store, snapshot) = sentinel_store::upgrade::open_upgrading(&path, Durability::Full)
        .map_err(|error| match error {
            sentinel_store::Error::AlreadyOwned => fail(format!(
                "a controller or another command has {} open and takes no commands now; try again, or stop sentinel-server first",
                path.display()
            )),
            error => fail(format!("cannot open {}: {error}", path.display())),
        })?;
    if let Some(snapshot) = snapshot {
        eprintln!(
            "the database was upgraded to schema {}; the copy from before is {}",
            sentinel_store::schema::LATEST,
            snapshot.display()
        );
    }
    Ok(store)
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn duration_ms(text: &str, max_ms: i64) -> Result<i64, Error> {
    // Split on the last character boundary; a byte offset could land inside a multibyte unit.
    let (digits, unit) = text.split_at(text.char_indices().last().map_or_default(|(at, _)| at));
    let scale = match unit {
        "d" => DAY_MS,
        "h" => 60 * 60 * 1000,
        "m" => 60 * 1000,
        "s" => 1000,
        _ => return Err(fail("duration must end in d, h, m or s, as in 30d")),
    };
    let value: i64 = digits
        .parse()
        .map_err(|_| fail("duration must be a whole number of units, as in 30d"))?;
    value
        .checked_mul(scale)
        .filter(|ms| (1..=max_ms).contains(ms))
        .ok_or_else(|| {
            fail(format!(
                "duration must be between 1s and {}d",
                max_ms / DAY_MS
            ))
        })
}

fn resolve_user(store: &Store, value: &str) -> Result<UserId, Error> {
    let unknown = || fail("no account with that username, address or identifier");
    if value.contains('@') {
        let owned = value.to_owned();
        return store
            .read(move |conn| email::user_by_address(conn, &owned))
            .ok()
            .flatten()
            .ok_or_else(unknown);
    }
    if let Ok(id) = value.parse::<UserId>() {
        return store
            .read(move |conn| lookup::known_user(conn, id))
            .map(|()| id)
            .map_err(|_| unknown());
    }
    let owned = value.to_owned();
    store
        .read(move |conn| lookup::user_by_username(conn, &owned))
        .map_err(|_| unknown())
}

fn resolve_target(
    store: &Store,
    tenant: Option<&String>,
    repo: Option<&String>,
) -> Result<(Option<TenantId>, Option<RepoId>), Error> {
    let Some(slug) = tenant else {
        if repo.is_some() {
            return Err(fail("--repo requires --tenant"));
        }
        return Ok((None, None));
    };
    let owned = slug.clone();
    let tenant = store
        .read(move |conn| lookup::tenant_by_slug(conn, &owned))
        .map_err(|_| fail("no active tenant with that slug"))?;
    let Some(name) = repo else {
        return Ok((Some(tenant), None));
    };
    let owned = name.clone();
    let repo = store
        .read(move |conn| lookup::repo_by_name(conn, tenant, &owned))
        .map_err(|_| fail("no repository with that name in that tenant"))?;
    Ok((Some(tenant), Some(repo)))
}

fn role(value: &str) -> Result<Role, Error> {
    match value {
        "reader" => Ok(Role::Reader),
        "operator" => Ok(Role::Operator),
        "admin" => Ok(Role::TenantAdmin),
        other => Err(fail(format!(
            "unknown role {other}; use reader, operator or admin"
        ))),
    }
}

const fn role_name(value: Role) -> &'static str {
    match value {
        Role::Reader => "reader",
        Role::Operator => "operator",
        Role::TenantAdmin => "admin",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_need_a_unit_and_never_split_a_character() {
        assert_eq!(duration_ms("7d", 30 * DAY_MS).ok(), Some(7 * DAY_MS));
        assert_eq!(duration_ms("90s", DAY_MS).ok(), Some(90_000));
        for bad in ["30д", "é", "", "d", "0d", "1.5d"] {
            assert!(duration_ms(bad, 30 * DAY_MS).is_err(), "{bad}");
        }
    }
}
