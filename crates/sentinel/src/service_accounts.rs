use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use serde_json::Value;

use crate::client::{self, Client, ClientArgs, Output};

#[derive(Args, Debug)]
pub struct ServiceAccountArgs {
    #[command(flatten)]
    pub client: ClientArgs,
    #[command(subcommand)]
    pub command: ServiceAccountCommand,
}

/// Only what a token may do. Creating an account, allowing it a repository and issuing its grant take a browser
/// session's fresh proof.
#[derive(Subcommand, Debug)]
pub enum ServiceAccountCommand {
    /// List a service principal's grants as metadata
    Grants {
        /// Tenant slug (default: the profile's context)
        #[arg(long, value_name = "SLUG")]
        tenant: Option<String>,
        /// The service principal's usr_ identifier
        account: String,
    },
    /// Revoke a grant by its grt_ identifier
    Revoke {
        /// The grant's grt_ identifier
        grant: String,
    },
}

pub fn run(args: ServiceAccountArgs) -> Result<(), client::Error> {
    let output = args.client.output();
    let request = Request::from(args.command)?;
    let client = Client::connect(&args.client)?;
    request.send(&client, output)
}

enum Request {
    Grants {
        tenant: Option<String>,
        account: String,
    },
    Revoke {
        grant: String,
    },
}

impl Request {
    fn from(command: ServiceAccountCommand) -> Result<Request, client::Error> {
        Ok(match command {
            ServiceAccountCommand::Grants { tenant, account } => Request::Grants {
                tenant: tenant.map(segment_owned("tenant")).transpose()?,
                account: segment_owned("account")(account)?,
            },
            ServiceAccountCommand::Revoke { grant } => Request::Revoke {
                grant: segment_owned("grant")(grant)?,
            },
        })
    }

    fn send(self, client: &Client, output: Output) -> Result<(), client::Error> {
        match self {
            Request::Grants { tenant, account } => {
                let path = format!(
                    "{}/service-accounts/{account}/grants",
                    accounts(client, tenant.as_deref())?
                );
                let listed = client.get(&path)?;
                let items = listed["grants"].as_array().map_or(&[][..], Vec::as_slice);
                match output {
                    Output::Json => client::emit(output, &listed, String::new),
                    _ => {
                        for grant in items {
                            client::emit_item(output, grant, || grant_line(grant));
                        }
                    }
                }
            }
            Request::Revoke { grant } => {
                let revoked = client.delete(&format!("/api/v1/grants/{grant}"))?;
                client::emit(output, &revoked, || format!("revoked {grant}\n"));
            }
        }
        Ok(())
    }
}

fn accounts(client: &Client, tenant: Option<&str>) -> Result<String, client::Error> {
    let tenant = match tenant {
        Some(tenant) => tenant,
        None => client.default_tenant().ok_or_else(|| {
            client::Error::usage(
                "name a tenant with --tenant, or set one: sentinel context use SLUG",
            )
        })?,
    };
    segment(tenant, "tenant")?;
    Ok(format!("/api/v1/tenants/{tenant}"))
}

fn segment(value: &str, what: &str) -> Result<(), client::Error> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if valid {
        Ok(())
    } else {
        Err(client::Error::usage(format!("invalid {what}: {value:?}")))
    }
}

fn segment_owned(what: &'static str) -> impl Fn(String) -> Result<String, client::Error> {
    move |value| segment(&value, what).map(|()| value)
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("-")
}

fn when(value: &Value) -> String {
    let Some(at) = value.as_i64() else {
        return "-".to_owned();
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    let (past, delta) = if at >= now {
        (false, at - now)
    } else {
        (true, now - at)
    };
    let span = match delta {
        d if d >= 86_400_000 => format!("{}d", d / 86_400_000),
        d if d >= 3_600_000 => format!("{}h", d / 3_600_000),
        d => format!("{}m", d / 60_000),
    };
    if past {
        format!("{span} ago")
    } else {
        format!("in {span}")
    }
}

fn grant_line(grant: &Value) -> String {
    let state = if grant["revoked"].as_bool() == Some(true) {
        "revoked".to_owned()
    } else {
        format!("expires {}", when(&grant["expires_ms"]))
    };
    format!(
        "{}\t{}\t{}\t{}\t{state}\n",
        text(&grant["id"]),
        text(&grant["name"]),
        grant["repo"].as_str().unwrap_or("*"),
        text(&grant["scope"]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segments_are_checked_locally() {
        for ok in ["acme", "app.v2", "usr_0123", "a-b_c~d"] {
            assert!(segment(ok, "x").is_ok(), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "a?b", "a#b", "a%2F", "a b", "é"] {
            assert!(segment(bad, "x").is_err(), "{bad}");
        }
    }
}
