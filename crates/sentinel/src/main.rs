#[cfg(all(any(feature = "server", feature = "worker"), not(target_os = "linux")))]
compile_error!(
    "Sentinel server and worker builds require Linux; omit these features for CLI builds."
);

#[cfg(all(target_os = "linux", feature = "server"))]
mod admin;
mod api;
mod cli;
#[cfg(all(target_os = "linux", any(feature = "server", feature = "worker")))]
// Each role installs itself with its own part of it.
#[cfg_attr(not(all(feature = "server", feature = "worker")), allow(dead_code))]
mod host;
#[cfg(all(target_os = "linux", feature = "server"))]
mod master_key;
#[cfg(all(target_os = "linux", any(feature = "server", feature = "worker")))]
mod notify;
mod pipeline;
#[cfg(all(target_os = "linux", feature = "server"))]
mod server_host;
#[cfg(all(target_os = "linux", any(feature = "server", feature = "worker")))]
mod service;
#[cfg(all(target_os = "linux", any(feature = "server", feature = "worker")))]
#[cfg_attr(not(all(feature = "server", feature = "worker")), allow(dead_code))]
mod update;
#[cfg(all(target_os = "linux", feature = "worker"))]
mod worker_host;
#[cfg(all(target_os = "linux", feature = "worker"))]
mod worker_metrics;

use clap::Parser;
use sentinel::{client, commands::Invocation};
use std::process::ExitCode;

use cli::{Cli, Command};

#[cfg(all(target_os = "linux", feature = "server"))]
fn run_admin(args: cli::AdminArgs) -> ExitCode {
    match admin::run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Without a message, a line before said why.
            if !error.message.is_empty() {
                eprintln!("error: {}", error.message);
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "server")))]
fn run_admin(_args: cli::AdminArgs) -> ExitCode {
    eprintln!(
        "error: admin runs on the controller's own host; use a Linux binary built with --features server"
    );
    ExitCode::from(2)
}

#[cfg(all(target_os = "linux", feature = "worker"))]
fn run_worker_command(command: cli::WorkerHostCommand) -> ExitCode {
    installed(worker_host::run(command))
}

#[cfg(all(target_os = "linux", any(feature = "server", feature = "worker")))]
fn installed(outcome: host::Result<()>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            // Without a message, the program it ran has said why.
            if !failure.message.is_empty() {
                let kind = if failure.code == 2 {
                    "refused"
                } else {
                    "error"
                };
                eprintln!("{kind}: {}", failure.message);
            }
            ExitCode::from(failure.code)
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "worker")))]
fn run_worker_command(_command: cli::WorkerHostCommand) -> ExitCode {
    eprintln!(
        "error: installing and managing a worker needs a Linux binary built with --features worker"
    );
    ExitCode::from(2)
}

#[cfg(all(target_os = "linux", feature = "server"))]
fn run_server_command(command: cli::ServerHostCommand) -> ExitCode {
    installed(server_host::run(command))
}

#[cfg(not(all(target_os = "linux", feature = "server")))]
fn run_server_command(_command: cli::ServerHostCommand) -> ExitCode {
    unavailable("server")
}

#[cfg(all(target_os = "linux", feature = "server"))]
fn run_server(args: cli::ServiceArgs) -> ExitCode {
    served(service::server(&args))
}

#[cfg(not(all(target_os = "linux", feature = "server")))]
fn run_server(_args: cli::ServiceArgs) -> ExitCode {
    unavailable("server")
}

#[cfg(all(target_os = "linux", feature = "worker"))]
fn run_worker(args: cli::ServiceArgs) -> ExitCode {
    served(service::worker(&args))
}

#[cfg(not(all(target_os = "linux", feature = "worker")))]
fn run_worker(_args: cli::ServiceArgs) -> ExitCode {
    unavailable("worker")
}

#[cfg(all(target_os = "linux", any(feature = "server", feature = "worker")))]
fn served(outcome: Result<(), service::Error>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if !error.reported {
                eprintln!("error: {}", error.message);
            }
            ExitCode::from(error.code)
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "server", feature = "worker")))]
fn unavailable(role: &str) -> ExitCode {
    eprintln!(
        "error: {role} is unavailable in this build; use a Linux binary built with --features {role}"
    );
    ExitCode::from(2)
}

fn finish(outcome: Result<(), client::Error>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            client::report(&error);
            ExitCode::from(error.exit as u8)
        }
    }
}

/// `sentinel-worker` is the installed worker's command: `sentinel worker` with the rest of the line.
fn arguments(
    args: impl Iterator<Item = std::ffi::OsString>,
) -> impl Iterator<Item = std::ffi::OsString> {
    let mut args = args.peekable();
    let installed = args
        .peek()
        .and_then(|name| std::path::Path::new(name).file_name())
        .is_some_and(|name| name == "sentinel-worker");
    let program = args.next();
    program
        .into_iter()
        .chain(installed.then(|| "worker".into()))
        .chain(args)
}

// Clap would echo the offending argument; a secret value must not reach captured stderr.
fn parse() -> Result<Cli, ExitCode> {
    use clap::error::ErrorKind;
    let error = match Cli::try_parse_from(arguments(std::env::args_os())) {
        Ok(cli) => return Ok(cli),
        Err(error) => error,
    };
    let mut args = arguments(std::env::args_os()).skip(1);
    let first = args.next();
    let secret = first.as_ref().is_some_and(|arg| arg == "secret");
    let enrolling = first.as_ref().is_some_and(|arg| arg == "worker")
        && args
            .next()
            .is_some_and(|arg| arg == "enroll" || arg == "install");
    let quoting = matches!(
        error.kind(),
        ErrorKind::UnknownArgument
            | ErrorKind::InvalidValue
            | ErrorKind::InvalidSubcommand
            | ErrorKind::ValueValidation
            | ErrorKind::TooManyValues
            | ErrorKind::WrongNumberOfValues
            | ErrorKind::NoEquals
            | ErrorKind::InvalidUtf8
            | ErrorKind::ArgumentConflict
    );
    if secret && quoting {
        eprintln!(
            "error: unexpected or invalid argument to `sentinel secret` (not shown); secret values are never accepted as arguments: use --stdin, --file or the hidden prompt\n\nFor more information, try 'sentinel secret --help'."
        );
        return Err(ExitCode::from(2));
    }
    if enrolling && quoting {
        eprintln!(
            "error: unexpected or invalid argument (not shown); the enrollment secret is never accepted as an argument, only on standard input

For more information, try 'sentinel worker --help'."
        );
        return Err(ExitCode::from(2));
    }
    error.exit()
}

fn main() -> ExitCode {
    let cli = match parse() {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    match cli.command {
        Command::Server(args) => match args.command {
            Some(command) => run_server_command(command),
            None => run_server(args.service),
        },
        Command::Worker(args) => match args.command {
            Some(command) => run_worker_command(command),
            None => run_worker(args.service),
        },
        Command::Pipeline(args) => pipeline::run(args),
        Command::Api(args) => finish(api::run(args)),
        Command::Mcp(args) => finish(sentinel::mcp::run(args)),
        Command::Admin(args) => run_admin(args),
        Command::Auth(args) => finish(sentinel::auth_cmd::run(args)),
        Command::Context(args) => finish(sentinel::auth_cmd::run_context(args)),
        Command::Doctor(args) => finish(sentinel::doctor::run(args)),
        Command::ServiceAccount(args) => finish(sentinel::service_accounts::run(args)),
        Command::Run(args) => finish(sentinel::commands::run(Invocation::Run(args))),
        Command::Status(args) => finish(sentinel::commands::run(Invocation::Status(args))),
        Command::Wait(args) => finish(sentinel::commands::run(Invocation::Wait(args))),
        Command::Job(args) => finish(sentinel::commands::run(Invocation::Job(args))),
        Command::Log(args) => finish(sentinel::commands::run(Invocation::Log(args))),
        Command::Workers(args) => finish(sentinel::commands::run(Invocation::Workers(args))),
        Command::Queue(args) => finish(sentinel::commands::run(Invocation::Queue(args))),
        Command::Artifact(args) => finish(sentinel::commands::run(Invocation::Artifact(args))),
        Command::Cache(args) => finish(sentinel::commands::run(Invocation::Cache(args))),
        Command::Secret(args) => finish(sentinel::commands::run(Invocation::Secret(args))),
    }
}

#[cfg(test)]
mod secret_cli_tests {
    use clap::Parser;

    use crate::{Cli, arguments};

    #[test]
    fn the_installed_command_is_the_worker_command() {
        let of = |line: &[&str]| -> Vec<String> {
            arguments(line.iter().map(Into::into))
                .map(|arg| arg.into_string().unwrap())
                .collect()
        };
        assert_eq!(
            of(&["/usr/local/bin/sentinel-worker", "upgrade"]),
            ["/usr/local/bin/sentinel-worker", "worker", "upgrade"]
        );
        assert_eq!(of(&["sentinel", "worker"]), ["sentinel", "worker"]);
    }

    #[test]
    fn the_command_tree_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn set_refuses_conflicting_secret_input_sources() {
        let base = ["sentinel", "secret", "set", "TOKEN", "--tenant", "acme"];
        assert!(Cli::try_parse_from([base.as_slice(), &["--stdin"]].concat()).is_ok());
        assert!(
            Cli::try_parse_from([base.as_slice(), &["--stdin", "--file", "secret.txt"]].concat())
                .is_err()
        );
    }
}
