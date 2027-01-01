//! The token GitHub gives a workflow run to prove which run it is ("OpenID Connect", GitHub Actions). Everything in one
//! is a stranger's claim until the signature holds.

use std::{
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sentinel_core::UnixMillis;
use serde_json::Value;

use crate::{Error, Result, http::Client};

pub const ISSUER: &str = "https://token.actions.githubusercontent.com";
/// GitHub's tokens have some 2 KiB.
pub const MAX_TOKEN: usize = 8 * 1024;
/// How far the clocks of GitHub and of this machine may be apart.
const LEEWAY_S: i64 = 60;
/// A key that GitHub withdraws is used no longer than this after it.
const FRESH: Duration = Duration::from_secs(60 * 60);
/// The same while GitHub does not answer.
const STALE: Duration = Duration::from_secs(24 * 60 * 60);
/// Anybody can send a token that names an unknown key, so they are looked up no more often.
const AGAIN: Duration = Duration::from_secs(60);
/// Longer than the client waits for an answer.
const WAIT: Duration = Duration::from_secs(12);
const MAX_KEYS: usize = 32;

/// What a run is allowed to say of itself. The subject is left out: its form is the repository's to change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub audience: String,
    /// The whole ref, such as `refs/heads/main`.
    pub git_ref: String,
    /// The commit that started the run: for a push the new tip of the branch.
    pub commit: String,
    /// The commit the workflow was read from.
    pub workflow_commit: String,
    pub event: String,
    pub repository: u64,
    pub owner: u64,
    pub run: u64,
    pub attempt: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not a token of GitHub that is good now.
    Invalid,
    /// The key is not known, and GitHub could not be asked for it, or not yet again.
    Unavailable,
}

struct Key {
    id: String,
    n: Vec<u8>,
    e: Vec<u8>,
}

#[derive(Default)]
struct Known {
    keys: Arc<[Key]>,
    read: Option<Instant>,
    asked: Option<Instant>,
    asking: bool,
}

/// The keys GitHub signs these tokens with.
pub struct Issuer {
    address: String,
    http: Client,
    known: Mutex<Known>,
    told: Condvar,
}

impl Default for Issuer {
    fn default() -> Self {
        Self::at(ISSUER)
    }
}

impl Issuer {
    pub fn at(address: &str) -> Issuer {
        Issuer {
            address: address.to_owned(),
            http: Client::new(),
            known: Mutex::default(),
            told: Condvar::new(),
        }
    }

    /// What `token` says, if GitHub signed it and it is good at `now`. `away` is called before a wait for GitHub, and
    /// what it returns is dropped after it.
    pub fn verify<T>(
        &self,
        token: &str,
        now: UnixMillis,
        away: impl FnOnce() -> T,
    ) -> std::result::Result<Claims, Refused> {
        let token = Token::parse(token).ok_or(Refused::Invalid)?;
        let keys = self.keys(&token.key, away)?;
        let key = keys
            .iter()
            .find(|key| key.id == token.key)
            .ok_or(Refused::Invalid)?;
        RsaPublicKeyComponents {
            n: &key.n,
            e: &key.e,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            token.signed.as_bytes(),
            &token.signature,
        )
        .map_err(|_| Refused::Invalid)?;
        claims(token.payload, &self.address, now.0.div_euclid(1000)).ok_or(Refused::Invalid)
    }

    fn lock(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The keys, read from GitHub when `wanted` is not among them or they are old.
    fn keys<T>(
        &self,
        wanted: &str,
        away: impl FnOnce() -> T,
    ) -> std::result::Result<Arc<[Key]>, Refused> {
        let began = Instant::now();
        let usable = |known: &Known, age: Duration| {
            known.read.is_some_and(|at| at.elapsed() < age)
                && known.keys.iter().any(|key| key.id == wanted)
        };
        let mut known = self.lock();
        if usable(&known, FRESH) {
            return Ok(Arc::clone(&known.keys));
        }
        if known.asking {
            drop(known);
            {
                // Coming back can wait for others, who in turn may want the keys: nothing is held then.
                let _away = away();
                drop(
                    self.told
                        .wait_timeout_while(self.lock(), WAIT, |known| known.asking)
                        .unwrap_or_else(|p| p.into_inner()),
                );
            }
            known = self.lock();
        } else if known.asked.is_none_or(|at| at.elapsed() >= AGAIN) {
            known.asking = true;
            known.asked = Some(Instant::now());
            drop(known);
            let read = {
                let _away = away();
                self.read()
            };
            known = self.lock();
            known.asking = false;
            if let Ok(keys) = read {
                known.keys = keys;
                known.read = Some(Instant::now());
            }
            self.told.notify_all();
        }
        if usable(&known, STALE) {
            return Ok(Arc::clone(&known.keys));
        }
        // An unknown key is the token's fault only if the keys were read for it: GitHub may have a new one.
        Err(match known.read {
            Some(at) if at >= began => Refused::Invalid,
            _ => Refused::Unavailable,
        })
    }

    fn read(&self) -> Result<Arc<[Key]>> {
        let set = self
            .http
            .get_anonymous(&format!("{}/.well-known/jwks", self.address))?;
        keys(&set).ok_or(Error::Response("signing keys"))
    }
}

/// The keys of a JSON Web Key Set that sign with RS256. Others are passed over.
fn keys(set: &Value) -> Option<Arc<[Key]>> {
    let keys: Arc<[Key]> = set["keys"]
        .as_array()?
        .iter()
        .take(MAX_KEYS)
        .filter_map(|key| {
            let text = |name: &str| key[name].as_str();
            let other = |name: &str, ours: &str| text(name).is_some_and(|value| value != ours);
            if text("kty") != Some("RSA") || other("alg", "RS256") || other("use", "sig") {
                return None;
            }
            let number = |name: &str| URL_SAFE_NO_PAD.decode(text(name)?).ok();
            Some(Key {
                id: text("kid")?.to_owned(),
                n: number("n")?,
                e: number("e")?,
            })
        })
        .collect();
    (!keys.is_empty()).then_some(keys)
}

/// A token taken apart, and nothing in it believed.
struct Token<'a> {
    key: String,
    signed: &'a str,
    payload: &'a str,
    signature: Vec<u8>,
}

impl<'a> Token<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        if text.len() > MAX_TOKEN {
            return None;
        }
        let (signed, signature) = text.rsplit_once('.')?;
        let (header, payload) = signed.split_once('.')?;
        if payload.contains('.') {
            return None;
        }
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
        // The only algorithm, whatever a token says: one that names another would be checked with the wrong key, or none.
        if header["alg"] != "RS256" || header.get("crit").is_some() {
            return None;
        }
        Some(Self {
            key: header["kid"].as_str()?.to_owned(),
            signed,
            payload,
            signature: URL_SAFE_NO_PAD.decode(signature).ok()?,
        })
    }
}

fn claims(payload: &str, issuer: &str, now_s: i64) -> Option<Claims> {
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    let text = |name: &str| claims[name].as_str();
    // GitHub writes its numbers as strings.
    let number = |name: &str| {
        text(name)?
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0 && i64::try_from(*n).is_ok())
    };
    let good = text("iss") == Some(issuer)
        && claims["exp"].as_i64()?.saturating_add(LEEWAY_S) > now_s
        && claims["nbf"].as_i64()?.saturating_sub(LEEWAY_S) <= now_s;
    if !good {
        return None;
    }
    Some(Claims {
        audience: text("aud")?.to_owned(),
        git_ref: text("ref")?.to_owned(),
        commit: text("sha")?.to_owned(),
        workflow_commit: text("workflow_sha")?.to_owned(),
        event: text("event_name")?.to_owned(),
        repository: number("repository_id")?,
        owner: number("repository_owner_id")?,
        run: number("run_id")?,
        attempt: number("run_attempt")?.try_into().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{FakeGithub, actions::Signer};
    use serde_json::json;

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

    fn served(signer: &Signer) -> (FakeGithub, Issuer) {
        let github = FakeGithub::start("unused");
        github.replay("/.well-known/jwks", &signer.keys().to_string());
        let issuer = Issuer::at(&github.base());
        (github, issuer)
    }

    fn check(issuer: &Issuer, token: &str) -> std::result::Result<Claims, Refused> {
        issuer.verify(token, NOW, || ())
    }

    #[test]
    fn a_token_github_signed_says_which_run_it_is() {
        let signer = Signer::new("one");
        let (_github, issuer) = served(&signer);
        let claims = signer.claims(&issuer.address, "sentinel-1", "refs/heads/x", NOW);
        let read = check(&issuer, &signer.sign(&claims)).unwrap();
        assert_eq!(
            read,
            Claims {
                audience: "sentinel-1".into(),
                git_ref: "refs/heads/x".into(),
                commit: "0123456789abcdef0123456789abcdef01234567".into(),
                workflow_commit: "0123456789abcdef0123456789abcdef01234567".into(),
                event: "push".into(),
                repository: 74,
                owner: 65,
                run: 9_001,
                attempt: 2,
            }
        );
    }

    #[test]
    fn whatever_github_did_not_sign_for_now_is_refused() {
        let signer = Signer::new("one");
        let (_github, issuer) = served(&signer);
        let good = signer.claims(&issuer.address, "sentinel-1", "refs/heads/x", NOW);
        let signed = signer.sign(&good);
        assert!(check(&issuer, &signed).is_ok());

        let now_s = NOW.0 / 1000;
        for (what, name, value) in [
            ("another issuer", "iss", json!("https://token.example")),
            (
                "the real issuer, whose keys these are not",
                "iss",
                json!(ISSUER),
            ),
            ("expired", "exp", json!(now_s - LEEWAY_S)),
            ("not good yet", "nbf", json!(now_s + LEEWAY_S + 1)),
            ("no end", "exp", Value::Null),
            ("an end that is text", "exp", json!("9999999999")),
            ("several audiences", "aud", json!(["sentinel-1"])),
            ("no commit", "sha", Value::Null),
            ("no commit of the workflow", "workflow_sha", Value::Null),
            ("no repository", "repository_id", Value::Null),
            (
                "a repository that is no number",
                "repository_id",
                json!("74 "),
            ),
            (
                "a number beyond the database",
                "run_id",
                json!("9223372036854775808"),
            ),
        ] {
            let mut claims = good.clone();
            claims[name] = value;
            let refused = check(&issuer, &signer.sign(&claims));
            assert_eq!(refused, Err(Refused::Invalid), "{what}");
        }
        for (name, value) in [("exp", now_s - LEEWAY_S + 1), ("nbf", now_s + LEEWAY_S)] {
            let mut claims = good.clone();
            claims[name] = json!(value);
            assert!(
                check(&issuer, &signer.sign(&claims)).is_ok(),
                "{name} within a minute"
            );
        }

        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let (head, signature) = signed.rsplit_once('.').unwrap();
        let (header, payload) = head.split_once('.').unwrap();
        let mut other = good.clone();
        other["repository_id"] = json!("75");
        let none = encode(&json!({"typ": "JWT", "alg": "none", "kid": "one"}));
        let hmac = encode(&json!({"typ": "JWT", "alg": "HS256", "kid": "one"}));
        // HMAC with the public key as its secret, which is what the key set gives everybody.
        let public = signer.keys()["keys"][0]["n"].as_str().unwrap().to_owned();
        let forged = {
            let key = aws_lc_rs::hmac::Key::new(
                aws_lc_rs::hmac::HMAC_SHA256,
                &URL_SAFE_NO_PAD.decode(public).unwrap(),
            );
            let text = format!("{hmac}.{payload}");
            let tag = aws_lc_rs::hmac::sign(&key, text.as_bytes());
            format!("{text}.{}", URL_SAFE_NO_PAD.encode(tag))
        };
        let changed = {
            let mut bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
            bytes[100] ^= 1;
            URL_SAFE_NO_PAD.encode(bytes)
        };
        for (what, token) in [
            ("no signature", format!("{head}.")),
            ("alg none", format!("{none}.{payload}.")),
            (
                "alg none with the signature",
                format!("{none}.{payload}.{signature}"),
            ),
            ("alg HS256", forged),
            (
                "other claims",
                format!("{header}.{}.{signature}", encode(&other)),
            ),
            ("a changed signature", format!("{head}.{changed}")),
            ("another part", format!("{signed}.{signature}")),
            ("padding", format!("{signed}=")),
            ("nothing", String::new()),
            ("too long", format!("{head}.{}", "A".repeat(MAX_TOKEN))),
            (
                "the same key name, another key",
                Signer::new("one").sign(&good),
            ),
        ] {
            assert_eq!(check(&issuer, &token), Err(Refused::Invalid), "{what}");
        }
    }

    /// The set is what `https://token.actions.githubusercontent.com/.well-known/jwks` answered on 2027-01-01, with one of its
    /// keys and the certificate cut.
    #[test]
    fn the_key_set_of_github_is_read() {
        let set = json!({"keys": [
            {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "cc413527-173f-5a05-976e-9c52b1d7b431",
             "n": "w4M936N3ZxNaEblcUoBm-xu0-V9JxNx5S7TmF0M3SBK-2bmDyAeDdeIOTcIVZHG-ZX9N9W0u1yWafgWewHrsz66BkxXq3bscvQUTAw7W3s6TEeYY7o9shPkFfOiU3x_KYgOo06SpiFdymwJflRs9cnbaU88i5fZJmUepUHVllP2tpPWTi-7UA3AdP3cdcCs5bnFfTRKzH2W0xqKsY_jIG95aQJRBDpbiesefjuyxcQnOv88j9tCKWzHpJzRKYjAUM6OPgN4HYnaSWrPJj1v41eEkFM1kORuj-GSH2qMVD02VklcqaerhQHIqM-RjeHsN7G05YtwYzomE5G-fZuwgvQ", "e": "AQAB"},
            {"kty": "EC", "alg": "ES256", "use": "sig", "kid": "other", "crv": "P-256"},
        ]});
        let keys = keys(&set).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            (keys[0].n.len(), keys[0].e.as_slice()),
            (256, &[1, 0, 1][..])
        );
    }

    /// The guard takes a handler permit again. Whoever has one may be waiting for the keys, so the wait for a permit must
    /// not hold them.
    #[test]
    fn a_handler_is_waited_for_without_holding_the_keys() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let signer = Signer::new("one");
        let (_github, issuer) = served(&signer);
        let token = signer.sign(&signer.claims(&issuer.address, "sentinel-1", "refs/heads/x", NOW));
        issuer.lock().asking = true;
        let held = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                issuer.verify(&token, NOW, || {
                    std::mem::DropGuard::new((), |()| {
                        held.store(issuer.known.try_lock().is_err(), Ordering::Release);
                    })
                })
            });
            std::thread::sleep(Duration::from_millis(200));
            issuer.lock().asking = false;
            issuer.told.notify_all();
        });
        assert!(!held.load(Ordering::Acquire));
    }

    #[test]
    fn github_is_asked_for_its_keys_at_most_once_a_minute() {
        let (signer, unknown) = (Signer::new("one"), Signer::new("two"));
        let (github, issuer) = served(&signer);
        let claims = signer.claims(&issuer.address, "sentinel-1", "refs/heads/x", NOW);
        let mut waits = 0;
        for token in [
            signer.sign(&claims),
            unknown.sign(&claims),
            signer.sign(&claims),
        ] {
            let _ = issuer.verify(&token, NOW, || waits += 1);
        }
        assert_eq!(waits, 1);
        // GitHub can have a new key that it was not asked about yet, so this is not the last word.
        let unknown = unknown.sign(&claims);
        assert_eq!(check(&issuer, &unknown), Err(Refused::Unavailable));
        issuer.lock().asked = Instant::now().checked_sub(AGAIN);
        assert_eq!(check(&issuer, &unknown), Err(Refused::Invalid));
        // Keys that were read stay good when GitHub is gone.
        drop(github);
        issuer.lock().asked = Instant::now().checked_sub(AGAIN);
        assert_eq!(check(&issuer, &unknown), Err(Refused::Unavailable));
        assert!(check(&issuer, &signer.sign(&claims)).is_ok());

        let nobody = Issuer::at("http://127.0.0.1:1");
        assert_eq!(
            check(&nobody, &signer.sign(&claims)),
            Err(Refused::Unavailable)
        );
    }
}
