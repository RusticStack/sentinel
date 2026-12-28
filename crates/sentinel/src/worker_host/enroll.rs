//! The machine's side of an enrollment: ask what the secret is for, check that the controller's link can be reached
//! from here, and redeem the secret for an identity made on this machine.
//!
//! Only the last step spends the secret. It goes to the controller's web address in the body of a request, never in
//! a URL, and nothing written here holds it; the private key never leaves the machine.
//!
//! `sentinel worker enroll` does this without a service, for a worker that runs in a container.

use std::{
    fs,
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use sentinel_auth::secret::{Digest, Secret, wipe_string};
use sentinel_core::WorkerId;
use sentinel_link::{
    Error,
    address::{Endpoint, Host},
    identity::Identity,
    session, tls,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    cli::{EnrollArgs, JobNetwork},
    host::{Failure, Result, at, replace, say},
};

const SECRET_INPUT_MAX: u64 = 4096;
const RESPONSE_MAX: u64 = 64 << 10;
const ATTEMPTS: u32 = 4;
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const REFUSED: &str = "the controller refused the enrollment secret: it is wrong, already used, withdrawn or expired. Create a new one on the Workers page";

pub fn run(args: &EnrollArgs) -> Result<()> {
    let controller = Controller::new(&args.controller_url)?;
    let identity = [args.data_dir.join("worker.id"), args.config.clone()];
    for path in &identity {
        if path.symlink_metadata().is_ok() {
            return Err(Failure::refused(format!(
                "{} exists: this worker is enrolled already",
                path.display()
            )));
        }
    }
    let secret = read_secret()?;
    let target = controller.inspect(&secret)?;
    target.reach()?;
    fs::create_dir_all(&args.data_dir).map_err(at("create", &args.data_dir))?;
    let enrolled =
        controller.redeem(&secret, &args.data_dir, &worker_name(args.name.as_deref())?)?;
    let written = enrolled
        .config(&args.data_dir, JobNetwork::None, None)
        .and_then(|text| replace(&args.config, text.as_bytes(), 0o600));
    if let Err(failure) = written {
        forget(&args.data_dir);
        return Err(Failure::failed(format!(
            "{}. {}",
            failure.message,
            enrolled.remains()
        )));
    }
    say("enrolled", enrolled.summary());
    Ok(())
}

/// Removes the identity a failed enrollment made: it belongs to no worker that will ever run.
fn forget(data: &Path) {
    for name in ["worker.id", "worker.crt", "worker.key"] {
        let _ = fs::remove_file(data.join(name));
    }
}

/// The name the controller lists this worker under.
pub fn worker_name(asked: Option<&str>) -> Result<String> {
    let valid = |name: &str| (1..=128).contains(&name.len()) && !name.chars().any(char::is_control);
    match asked {
        Some(name) if valid(name) => Ok(name.to_owned()),
        Some(_) => Err(Failure::refused(
            "--name must be 1 to 128 bytes without control characters",
        )),
        None => Ok(fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .map(|name| name.trim().split('.').next().unwrap_or("").to_owned())
            .filter(|name| valid(name))
            .unwrap_or_else(|| "worker".to_owned())),
    }
}

/// The secret on the first line of standard input. Never from an argument, which every account can read.
pub fn read_secret() -> Result<Secret> {
    if io::stdin().is_terminal() {
        return Err(Failure::refused(
            "no enrollment secret on standard input. Paste the whole command from the Workers page, or redirect a file that holds the secret",
        ));
    }
    let mut text = String::new();
    let read = io::stdin()
        .lock()
        .take(SECRET_INPUT_MAX)
        .read_to_string(&mut text);
    let secret = read
        .ok()
        .and_then(|_| sentinel_auth::token::parse(text.lines().next()?.trim()));
    wipe_string(&mut text);
    secret.ok_or_else(|| {
        Failure::refused(
            "standard input does not start with an enrollment secret (sntl_ and 64 hex characters)",
        )
    })
}

/// The controller's web address.
pub struct Controller {
    pub url: String,
}

/// Where the worker will connect.
#[derive(Debug, Deserialize)]
pub struct Target {
    controller: String,
    controller_fingerprint: String,
    #[serde(default)]
    private: bool,
}

#[derive(Debug, Deserialize)]
struct Redeemed {
    worker: String,
    name: String,
    pool: String,
    #[serde(flatten)]
    target: Target,
}

/// A worker the controller knows.
pub struct Enrolled {
    pub worker: WorkerId,
    pub name: String,
    pool: String,
    target: Target,
}

impl Controller {
    pub fn new(url: &str) -> Result<Controller> {
        let url = url.trim_end_matches('/');
        let refused = || {
            Failure::refused(
                "--controller-url must be the controller's https:// address (http:// only on the controller's own machine)",
            )
        };
        let url = sentinel::client::normalize_server(url).map_err(|_| refused())?;
        Ok(Controller { url })
    }

    /// Asks where an enrollment leads. Spends nothing.
    pub fn inspect(&self, secret: &Secret) -> Result<Target> {
        let target: Target = self.post("/api/v1/worker-enrollments/inspect", secret, json!({}))?;
        target.parts()?;
        Ok(target)
    }

    /// Makes this machine's identity in `data` and spends the secret on it. On failure nothing of it is left.
    pub fn redeem(&self, secret: &Secret, data: &Path, name: &str) -> Result<Enrolled> {
        let made = (|| {
            let (identity, _) = Identity::load_or_generate(
                "worker",
                &data.join("worker.crt"),
                &data.join("worker.key"),
            )
            .map_err(|error| {
                Failure::failed(format!("cannot make this machine's identity: {error}"))
            })?;
            let worker = WorkerId::new();
            replace(
                &data.join("worker.id"),
                format!("{worker}\n").as_bytes(),
                0o600,
            )?;
            let reply: Redeemed = self.post(
                "/api/v1/worker-enrollments/redeem",
                secret,
                json!({
                    "worker": worker.to_string(),
                    "name": name,
                    "fingerprint": hex(&identity.fingerprint()),
                    "arch": std::env::consts::ARCH,
                }),
            )?;
            if reply.worker != worker.to_string() {
                return Err(unusable());
            }
            Ok(Enrolled {
                worker,
                name: reply.name,
                pool: reply.pool,
                target: reply.target,
            })
        })();
        if made.is_err() {
            forget(data);
        }
        made
    }

    fn post<T: DeserializeOwned>(&self, path: &str, secret: &Secret, rest: Value) -> Result<T> {
        // Spliced in as text, so the only copies of the secret are two strings wiped here. Its alphabet needs no
        // escaping.
        let mut token = sentinel_auth::token::format(secret);
        let rest = rest.to_string();
        let mut body = String::with_capacity(rest.len() + token.len() + 16);
        body.push_str("{\"secret\":\"");
        body.push_str(&token);
        body.push('"');
        if rest != "{}" {
            body.push(',');
        }
        body.push_str(&rest[1..]);
        wipe_string(&mut token);
        let answer = self.call(|agent| {
            agent
                .post(format!("{}{path}", self.url))
                .header("content-type", "application/json")
                .send(body.as_bytes())
        });
        wipe_string(&mut body);
        serde_json::from_slice(&answer?).map_err(|_| unusable())
    }

    /// One call, repeated while the controller is unreachable or asks to wait. Repeating a redemption is safe: the
    /// controller answers the same machine again.
    pub fn call(
        &self,
        send: impl Fn(
            &ureq::Agent,
        ) -> std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Vec<u8>> {
        let agent = ureq::Agent::new_with_config(
            sentinel::client::agent_config()
                .http_status_as_error(false)
                .max_redirects(0)
                .timeout_global(Some(CALL_TIMEOUT))
                .build(),
        );
        let mut last = String::new();
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(Duration::from_secs(1 << attempt));
            }
            let mut response = match send(&agent) {
                Ok(response) => response,
                Err(error) => {
                    last = format!("cannot reach {}: {error}", self.url);
                    continue;
                }
            };
            let status = response.status().as_u16();
            let mut text = Vec::new();
            let _ = response
                .body_mut()
                .as_reader()
                .take(RESPONSE_MAX)
                .read_to_end(&mut text);
            match status {
                200 => return Ok(text),
                403 => return Err(Failure::refused(REFUSED)),
                429 | 500..=599 => {
                    last = format!("{} asks to try again later (HTTP {status})", self.url);
                }
                _ => {
                    let said = serde_json::from_slice::<Value>(&text)
                        .ok()
                        .and_then(|error| Some(error.get("message")?.as_str()?.to_owned()));
                    return Err(Failure::refused(format!(
                        "{} refused the request (HTTP {status}){}",
                        self.url,
                        said.map_or_else(String::new, |said| format!(": {said}"))
                    )));
                }
            }
        }
        Err(Failure::refused(last))
    }
}

fn unusable() -> Failure {
    Failure::failed(
        "the controller's answer is unusable; is the address really a Sentinel controller?",
    )
}

pub fn hex(digest: &Digest) -> String {
    digest.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Target {
    fn parts(&self) -> Result<(Endpoint, Digest)> {
        let endpoint = self.controller.parse().map_err(|_| unusable())?;
        let text = &self.controller_fingerprint;
        let mut digest = [0u8; 32];
        if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(unusable());
        }
        for (byte, at) in digest.iter_mut().zip((0..64).step_by(2)) {
            *byte = u8::from_str_radix(&text[at..at + 2], 16).map_err(|_| unusable())?;
        }
        Ok((endpoint, Digest(digest)))
    }

    /// Dials the link the way the worker will. The controller proves itself with its pinned certificate.
    pub fn reach(&self) -> Result<()> {
        let (endpoint, pin) = self.parts()?;
        let probe = Identity::generate("probe")
            .and_then(|identity| tls::client(identity, pin))
            .and_then(|client| session::probe(&endpoint, &client));
        let refused = |why: String| Err(Failure::refused(why));
        match probe {
            Ok(took) => {
                say(
                    "reach",
                    format_args!(
                        "{endpoint} answered with the expected identity ({} ms)",
                        took.as_millis()
                    ),
                );
                Ok(())
            }
            Err(Error::NoAnswer | Error::WrongController | Error::Tls(_)) => refused(format!(
                "{endpoint} answered, but it is not this controller. Another service has that port, or a proxy in between ends the connection"
            )),
            Err(Error::Lost) => refused(format!(
                "{endpoint} took the connection and then said nothing. Something between this machine and the controller holds it back"
            )),
            Err(_) if self.private => refused(format!(
                "{endpoint} did not answer. This controller is only on a private network: join this machine to it first"
            )),
            Err(Error::Io(error))
                if matches!(endpoint.host, Host::Name(_)) && endpoint.resolve().is_err() =>
            {
                refused(format!(
                    "this machine cannot resolve {}: {error}",
                    endpoint.host
                ))
            }
            Err(error) => refused(format!(
                "{endpoint} did not answer from this machine ({error}). Open TCP {} on the controller's firewall",
                endpoint.port
            )),
        }
    }
}

impl Enrolled {
    pub fn summary(&self) -> String {
        format!(
            "{} in pool \"{}\" as \"{}\"",
            self.worker, self.pool, self.name
        )
    }

    /// What is left at the controller when this machine cannot go on.
    pub fn remains(&self) -> String {
        format!(
            "The controller has enrolled worker {}; remove it on the Workers page, and use a new enrollment",
            self.worker
        )
    }

    /// The worker's configuration. `microvm` is the directory of the files a microVM needs, when it has them.
    pub fn config(
        &self,
        data: &Path,
        network: JobNetwork,
        microvm: Option<&PathBuf>,
    ) -> Result<String> {
        self.target.parts()?;
        let mut text = format!(
            "# Written when this worker was enrolled. Limits and priority are set on the controller.\ndata_dir = {}\ncontroller = {}\ncontroller_fingerprint = {}\njob_network = \"{}\"\n",
            quoted(&data.display().to_string())?,
            quoted(&self.target.controller)?,
            quoted(&self.target.controller_fingerprint)?,
            network.as_str(),
        );
        if let Some(dir) = microvm {
            text.push_str("\n[microvm]\n");
            for (key, file) in [
                ("firecracker", "firecracker"),
                ("kernel", "vmlinux"),
                ("agent", "sentinel-agent"),
            ] {
                text.push_str(&format!(
                    "{key} = {}\n",
                    quoted(&dir.join(file).display().to_string())?
                ));
            }
        }
        Ok(text)
    }
}

/// A TOML string of text that needs no escaping.
fn quoted(text: &str) -> Result<String> {
    if text.contains(['"', '\\']) || text.chars().any(char::is_control) {
        return Err(Failure::refused(format!(
            "{text:?} cannot be written to a configuration"
        )));
    }
    Ok(format!("\"{text}\""))
}
