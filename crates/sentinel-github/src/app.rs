use crate::{Error, Result, http::Client};
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

pub struct App {
    id: u64,
    key: RsaKeyPair,
    pub(crate) http: Client,
    pub(crate) endpoint: String,
}

/// One attempt to bring a webhook here, as GitHub tells it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// The attempt's own.
    pub id: u64,
    /// The webhook's: every attempt has the same.
    pub guid: String,
    /// It was asked for, so there was an attempt before it.
    pub again: bool,
    pub event: Option<String>,
    pub installation: Option<u64>,
    pub repository: Option<u64>,
    pub delivered_ms: i64,
    /// GitHub's words, such as "timed out".
    pub status: Option<String>,
    /// Zero when nothing answered.
    pub status_code: u16,
}

impl Delivery {
    /// As GitHub counts it: "200-399 range (inclusive)" is a success.
    pub fn arrived(&self) -> bool {
        (200..400).contains(&self.status_code)
    }

    /// When the webhook was first sent, if this is the attempt that tells.
    pub fn first_ms(&self) -> Option<i64> {
        (!self.again).then_some(self.delivered_ms)
    }

    /// Whether only this webhook starts or ends the work it is about. What the others tell, such as installations and
    /// members, is read from GitHub anyway, and an old "removed" after a newer "added" would take access away. A person
    /// who wanted a check run again has long found another way.
    pub fn starts_work(&self) -> bool {
        matches!(
            self.event.as_deref(),
            Some("push" | "pull_request" | "merge_group" | "workflow_job")
        )
    }
}

/// The public facts GitHub reports about the App itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Described {
    pub id: u64,
    pub slug: String,
    pub name: String,
    pub html_url: String,
    pub owner: String,
    pub owner_id: u64,
}

pub(crate) fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 100
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && slug != "."
        && slug != ".."
}

pub(crate) fn valid_text(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

/// An `https://` page, or plain HTTP to the loopback fake.
pub(crate) fn valid_page(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://127.0.0.1:"))
        && url.len() <= 256
        && !url
            .bytes()
            .any(|b| b <= b' ' || b == 127 || b"\"'<>\\`".contains(&b))
}

pub(crate) fn parse_described(v: &Value) -> Result<Described> {
    let text = |value: &Value, max: usize, what: &'static str| -> Result<String> {
        value
            .as_str()
            .filter(|s| valid_text(s, max))
            .map(str::to_owned)
            .ok_or(Error::Response(what))
    };
    Ok(Described {
        id: v["id"]
            .as_u64()
            .filter(|id| *id > 0)
            .ok_or(Error::Response("app id"))?,
        slug: v["slug"]
            .as_str()
            .filter(|s| valid_slug(s))
            .ok_or(Error::Response("app slug"))?
            .to_owned(),
        name: text(&v["name"], 100, "app name")?,
        html_url: v["html_url"]
            .as_str()
            .filter(|s| valid_page(s))
            .ok_or(Error::Response("app page"))?
            .to_owned(),
        owner: v["owner"]["login"]
            .as_str()
            .filter(|s| valid_login(s))
            .ok_or(Error::Response("app owner"))?
            .to_owned(),
        owner_id: v["owner"]["id"]
            .as_u64()
            .filter(|id| *id > 0)
            .ok_or(Error::Response("app owner"))?,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installation {
    pub id: u64,
    pub account_id: u64,
    pub login: String,
    pub personal: bool,
    pub suspended: bool,
    pub permissions_valid: bool,
    /// Actions read: `workflow_job` deliveries reach this installation.
    pub actions_read: bool,
    /// A self-hosted runner can be registered through this installation — organization
    /// self-hosted runners write, or repository administration write inside a personal
    /// namespace, which has no organization to register one in.
    pub registers_runners: bool,
    /// Contents write: the runner label change may be committed to a branch of its own.
    pub contents_write: bool,
    /// Pull requests write: its pull request may be opened and updated.
    pub pull_requests_write: bool,
    /// Workflows write: a commit may touch a file under `.github/workflows/`.
    pub workflows_write: bool,
    /// Every permission its owner accepted, with its access.
    pub granted: BTreeMap<String, String>,
    /// The App's name in addresses and in its bot's login, as it is now.
    pub app_slug: Option<String>,
}

impl Installation {
    /// Whether it may do what this permission says.
    pub fn grants(&self, permission: &str, access: &str) -> bool {
        match self.granted.get(permission).map(String::as_str) {
            Some("write") => matches!(access, "read" | "write"),
            Some(granted) => granted == access,
            None => false,
        }
    }
}

/// The account that moved a ref.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mover {
    /// The App whose bot it is; `None` for a person.
    pub app: Option<String>,
}

/// A pull request as GitHub has it now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pull {
    pub open: bool,
    pub head: String,
    /// The name of its base branch.
    pub base: String,
    pub updated_ms: Option<i64>,
    /// `Some(true)` once the test merge exists. `None` while GitHub is still working it out.
    pub mergeable: Option<bool>,
}

pub struct Token {
    pub secret: String,
    pub expires_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationRepo {
    pub id: u64,
    /// The account that owns it, by GitHub's id.
    pub owner: u64,
    pub name: String,
    pub full_name: String,
    pub clone_url: String,
    /// Absent for a repository without a commit on some GitHub versions.
    pub default_branch: Option<String>,
    pub private: bool,
    pub fork: bool,
    pub archived: bool,
    pub pushed_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallationRepos {
    pub repos: Vec<InstallationRepo>,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrgRole {
    Owner,
    Member,
}

/// `Unknown` proves neither membership nor absence; callers must not act as if it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer<T> {
    Known(T),
    Absent,
    Unknown {
        /// GitHub's own "later", in seconds, when it sent one.
        retry_after_s: Option<i64>,
    },
}

impl<T> Answer<T> {
    fn unknown(retry_after_s: Option<i64>) -> Self {
        Answer::Unknown { retry_after_s }
    }

    fn from_failure(reply: &crate::http::Reply) -> Self {
        let wait = reply
            .retry_after_s
            .or_else(|| {
                reply
                    .rate_limit_reset_s
                    .map(|at| at - crate::now_ms() / 1000)
            })
            .filter(|s| *s > 0);
        Answer::unknown(wait)
    }
}

pub(crate) fn valid_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 128
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn valid_path_part(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 100
        && part != "."
        && part != ".."
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

impl core::fmt::Debug for Token {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Token(redacted)")
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        sentinel_auth::secret::wipe_string(&mut self.secret);
    }
}

impl App {
    pub fn new(id: u64, pem: &str) -> Result<Self> {
        if id == 0 || pem.len() > 16 * 1024 {
            return Err(Error::Config("App key"));
        }
        let pkcs8 = pem.starts_with("-----BEGIN PRIVATE KEY-----");
        let (begin, end) = if pkcs8 {
            ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----")
        } else {
            (
                "-----BEGIN RSA PRIVATE KEY-----",
                "-----END RSA PRIVATE KEY-----",
            )
        };
        let content = pem
            .trim()
            .strip_prefix(begin)
            .and_then(|s| s.strip_suffix(end))
            .ok_or(Error::Config("App key"))?;
        let encoded: String = content
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let mut bytes = STANDARD
            .decode(encoded)
            .map_err(|_| Error::Config("App key"))?;
        let key = if pkcs8 {
            RsaKeyPair::from_pkcs8(&bytes)
        } else {
            RsaKeyPair::from_der(&bytes)
        };
        bytes.fill(0);
        let key = key.map_err(|_| Error::Config("App RSA key"))?;
        Ok(Self {
            id,
            key,
            http: Client::new(),
            endpoint: "https://api.github.com".into(),
        })
    }

    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self> {
        let trimmed = endpoint.trim_end_matches('/');
        let loopback = trimmed
            .strip_prefix("http://")
            .is_some_and(|rest| rest.starts_with("127.0.0.1:") || rest.starts_with("localhost:"));
        if !(trimmed.starts_with("https://") || loopback)
            || trimmed.len() > 256
            || trimmed.contains(['?', '#', ' '])
        {
            return Err(Error::Config("github endpoint"));
        }
        self.endpoint = trimmed.to_owned();
        Ok(self)
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// `GET /app` as the App itself: its slug, name, page and owner, all public.
    pub fn describe(&self, now_ms: i64) -> Result<Described> {
        let value = self
            .http
            .get_authenticated(&format!("{}/app", self.endpoint), &self.jwt(now_ms)?)?;
        let described = parse_described(&value)?;
        if described.id != self.id {
            return Err(Error::Response("app identity"));
        }
        Ok(described)
    }

    fn jwt(&self, now_ms: i64) -> Result<String> {
        if now_ms < 60_000 {
            return Err(Error::Config("App clock"));
        }
        let claims = json!({"iss":self.id.to_string(),"iat":now_ms/1000-60,"exp":now_ms/1000+540});
        let mut jwt = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                jwt.as_bytes(),
                &mut signature,
            )
            .map_err(|_| Error::Config("App signing"))?;
        jwt.push('.');
        URL_SAFE_NO_PAD.encode_string(signature, &mut jwt);
        Ok(jwt)
    }

    pub fn installation(&self, id: u64, now_ms: i64) -> Result<Installation> {
        let value = self.http.get_authenticated(
            &format!("{}/app/installations/{id}", self.endpoint),
            &self.jwt(now_ms)?,
        )?;
        parse_installation(&value, self.id, id)
    }

    pub fn installation_status(&self, id: u64, now_ms: i64) -> Result<Option<Installation>> {
        let reply = self.http.send_json(
            "GET",
            &format!("{}/app/installations/{id}", self.endpoint),
            &self.jwt(now_ms)?,
            None,
        )?;
        match reply.status {
            200 => parse_installation(&reply.body, self.id, id).map(Some),
            404 => Ok(None),
            _ => Err(reply.failure()),
        }
    }

    /// The App's installation on an account, by the account's immutable id. Only the first hundred are looked at: an App
    /// with more is not one that waits for its first.
    pub fn installed_on(&self, account: u64, now_ms: i64) -> Result<Option<Installation>> {
        let reply = self.http.send_json_bounded(
            "GET",
            &format!("{}/app/installations?per_page=100", self.endpoint),
            &self.jwt(now_ms)?,
            None,
            2 * 1024 * 1024,
        )?;
        if reply.status != 200 {
            return Err(reply.failure());
        }
        let list = reply
            .body
            .as_array()
            .ok_or(Error::Response("installations"))?;
        list.iter()
            .find(|each| each["account"]["id"].as_u64() == Some(account))
            .map(|each| {
                let id = each["id"]
                    .as_u64()
                    .filter(|id| *id > 0 && *id <= i64::MAX as u64)
                    .ok_or(Error::Response("installation identity"))?;
                parse_installation(each, self.id, id)
            })
            .transpose()
    }

    /// A page of the App's webhook attempts, newest first, and the cursor of the next. GitHub's filter for failed ones is
    /// not used: it is documented as 400 to 599, which leaves out what nothing answered.
    pub fn deliveries(
        &self,
        cursor: Option<&str>,
        now_ms: i64,
    ) -> Result<(Vec<Delivery>, Option<String>)> {
        let mut url = format!("{}/app/hook/deliveries?per_page=100", self.endpoint);
        if let Some(cursor) = cursor {
            url.push_str("&cursor=");
            url.push_str(cursor);
        }
        let jwt = self.jwt(now_ms)?;
        let reply = self
            .http
            .send_json_bounded("GET", &url, &jwt, None, 2 * 1024 * 1024)?;
        if reply.status != 200 {
            return Err(reply.failure());
        }
        let list = reply.body.as_array().ok_or(Error::Response("deliveries"))?;
        let list = list.iter().filter_map(parse_delivery).collect();
        Ok((list, reply.next_cursor))
    }

    /// The newest webhook of an installation, or of one of its repositories, that failed and has not arrived since.
    /// Only the three hundred newest attempts of the App are looked at.
    pub fn undelivered(
        &self,
        installation: u64,
        repository: u64,
        now_ms: i64,
    ) -> Result<Option<Delivery>> {
        let (mut arrived, mut failed) = (HashSet::new(), Vec::new());
        let mut cursor = None;
        for _ in 0..3 {
            let (list, next) = self.deliveries(cursor.as_deref(), now_ms)?;
            for each in list {
                if each.installation != Some(installation)
                    || each.repository.is_some_and(|id| id != repository)
                {
                    continue;
                }
                if each.arrived() {
                    arrived.insert(each.guid);
                } else {
                    failed.push(each);
                }
            }
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(failed
            .into_iter()
            .find(|each| !arrived.contains(&each.guid)))
    }

    /// Asks GitHub to deliver the webhook of this attempt again. False when it will not.
    pub fn redeliver(&self, attempt: u64, now_ms: i64) -> Result<bool> {
        let url = format!("{}/app/hook/deliveries/{attempt}/attempts", self.endpoint);
        let reply = self
            .http
            .send_json("POST", &url, &self.jwt(now_ms)?, None)?;
        match reply.status {
            200..300 => Ok(true),
            400 | 404 | 422 => Ok(false),
            _ => Err(reply.failure()),
        }
    }

    pub fn reconciliation_token(&self, installation: &Installation, now_ms: i64) -> Result<Token> {
        if installation.suspended || !installation.permissions_valid {
            return Err(Error::Response("installation access refused"));
        }
        let value = self.http.post_authenticated(
            &format!(
                "{}/app/installations/{}/access_tokens",
                self.endpoint, installation.id
            ),
            &self.jwt(now_ms)?,
            &json!({"permissions":{"contents":"read"}}),
        )?;
        parse_token(&value, now_ms, &[("contents", "read")])
    }

    /// `truncated` proves membership, never absence: a caller must not revoke what it did not see.
    pub fn installation_repositories(&self, token: &Token) -> Result<InstallationRepos> {
        const PER_PAGE: u32 = 100;
        const MAX_PAGES: u32 = 50;
        let mut repos = Vec::new();
        for page in 1..=MAX_PAGES {
            let reply = self.http.send_json_bounded(
                "GET",
                &format!(
                    "{}/installation/repositories?per_page={PER_PAGE}&page={page}",
                    self.endpoint
                ),
                &token.secret,
                None,
                2 * 1024 * 1024,
            )?;
            if reply.status != 200 {
                return Err(reply.failure());
            }
            let list = reply.body["repositories"]
                .as_array()
                .ok_or(Error::Response("repository list"))?;
            for repo in list {
                repos.push(parse_listed(repo)?);
            }
            if (list.len() as u32) < PER_PAGE {
                return Ok(InstallationRepos {
                    repos,
                    truncated: false,
                });
            }
        }
        Ok(InstallationRepos {
            repos,
            truncated: true,
        })
    }

    pub fn membership_token(&self, installation: &Installation, now_ms: i64) -> Result<Token> {
        if installation.suspended || !installation.permissions_valid || installation.personal {
            return Err(Error::Response("installation access refused"));
        }
        let value = self.http.post_authenticated(
            &format!(
                "{}/app/installations/{}/access_tokens",
                self.endpoint, installation.id
            ),
            &self.jwt(now_ms)?,
            &json!({"permissions":{"members":"read","metadata":"read"}}),
        )?;
        parse_token(&value, now_ms, &[("members", "read"), ("metadata", "read")])
    }

    pub fn user_login(&self, token: &Token, github_id: u64) -> Answer<String> {
        let reply = match self.http.send_json(
            "GET",
            &format!("{}/user/{github_id}", self.endpoint),
            &token.secret,
            None,
        ) {
            Ok(reply) => reply,
            Err(_) => return Answer::unknown(None),
        };
        match reply.status {
            200 => {
                let login = reply.body["login"].as_str().filter(|l| valid_login(l));
                match (reply.body["id"].as_u64(), login) {
                    (Some(id), Some(login)) if id == github_id => Answer::Known(login.to_owned()),
                    _ => Answer::unknown(None),
                }
            }
            404 | 410 => Answer::Absent,
            _ => Answer::from_failure(&reply),
        }
    }

    /// Identity is the numeric id: a renamed, reused or transferred account is `Unknown`, never a guess.
    pub fn org_membership(
        &self,
        token: &Token,
        org_login: &str,
        org_id: u64,
        github_id: u64,
        login: &str,
    ) -> Answer<OrgRole> {
        if !valid_login(org_login) || !valid_login(login) {
            return Answer::unknown(None);
        }
        let reply = match self.http.send_json(
            "GET",
            &format!("{}/orgs/{org_login}/memberships/{login}", self.endpoint),
            &token.secret,
            None,
        ) {
            Ok(reply) => reply,
            Err(_) => return Answer::unknown(None),
        };
        match reply.status {
            200 => {
                let body = &reply.body;
                if body["user"]["id"].as_u64() != Some(github_id)
                    || body["organization"]["id"].as_u64() != Some(org_id)
                {
                    return Answer::unknown(None);
                }
                match (body["state"].as_str(), body["role"].as_str()) {
                    (Some("active"), Some("admin")) => Answer::Known(OrgRole::Owner),
                    (Some("active"), Some("member")) => Answer::Known(OrgRole::Member),
                    (Some("pending"), _) => Answer::Absent,
                    _ => Answer::unknown(None),
                }
            }
            404 => Answer::Absent,
            _ => Answer::from_failure(&reply),
        }
    }

    pub fn repo_role(
        &self,
        token: &Token,
        owner: &str,
        name: &str,
        github_id: u64,
        login: &str,
    ) -> Answer<&'static str> {
        if !valid_login(login) || !valid_path_part(owner) || !valid_path_part(name) {
            return Answer::unknown(None);
        }
        let reply = match self.http.send_json(
            "GET",
            &format!(
                "{}/repos/{owner}/{name}/collaborators/{login}/permission",
                self.endpoint
            ),
            &token.secret,
            None,
        ) {
            Ok(reply) => reply,
            Err(_) => return Answer::unknown(None),
        };
        // The person's account was just resolved by id, so a 404 here means this token cannot see the
        // repository (removed, transferred, renamed or no longer installed); the caller confirms the
        // organization is unchanged before it believes that.
        if reply.status == 404 {
            return Answer::Absent;
        }
        if reply.status != 200 {
            return Answer::from_failure(&reply);
        }
        let body = &reply.body;
        if body["user"]["id"].as_u64() != Some(github_id) {
            return Answer::unknown(None);
        }
        let legacy = match body["permission"].as_str() {
            Some("admin") => "admin",
            Some("write") => "write",
            Some("read") => "read",
            Some("none") => "none",
            _ => return Answer::unknown(None),
        };
        let narrowed = match (body["role_name"].as_str(), legacy) {
            (Some("triage"), "write" | "read") => "triage",
            (Some("maintain"), "write") => "maintain",
            (Some("read"), "write" | "read") => "read",
            _ => legacy,
        };
        Answer::Known(narrowed)
    }

    pub fn source_token(
        &self,
        installation: u64,
        account: u64,
        repo: u64,
        remote: &str,
        now_ms: i64,
    ) -> Result<Token> {
        self.repository_token(
            installation,
            account,
            repo,
            remote,
            now_ms,
            &[("contents", "read")],
        )
    }

    pub fn checks_token(
        &self,
        installation: u64,
        account: u64,
        repo: u64,
        remote: &str,
        now_ms: i64,
    ) -> Result<Token> {
        self.repository_token(
            installation,
            account,
            repo,
            remote,
            now_ms,
            &[("checks", "write")],
        )
    }

    /// A token for a job: this repository, these permissions, nothing else. GitHub ends it after an hour;
    /// [`App::revoke`] ends it before.
    #[allow(clippy::too_many_arguments)]
    pub fn job_token(
        &self,
        installation: u64,
        account: u64,
        repo: u64,
        remote: &str,
        now_ms: i64,
        permissions: &[(&str, &str)],
    ) -> Result<Token> {
        if permissions.is_empty() {
            return Err(Error::Config("job token permissions"));
        }
        // GitHub refuses these too, but with an answer that a passing fault can give as well.
        let installed = self.installation(installation, now_ms)?;
        if permissions
            .iter()
            .any(|(name, access)| !installed.grants(name, access))
        {
            return Err(Error::Refused("the App lacks a permission"));
        }
        let installation = installed.id;
        self.repository_token(installation, account, repo, remote, now_ms, permissions)
    }

    /// Who moved this ref to this commit, as GitHub's list of the repository's activity says. `None` when the list has no
    /// such move or names nobody for it: it is of branches alone, and nothing says how soon a move is in it.
    #[allow(clippy::too_many_arguments)]
    pub fn mover(
        &self,
        installation: u64,
        account: u64,
        repo: u64,
        remote: &str,
        now_ms: i64,
        reference: &str,
        commit: &str,
    ) -> Result<Option<Mover>> {
        let read = [("contents", "read")];
        let token = self.repository_token(installation, account, repo, remote, now_ms, &read)?;
        let listed = self.http.get_authenticated(
            &format!(
                "{}/repositories/{repo}/activity?ref={}&per_page=30",
                self.endpoint,
                crate::checks::percent_encode(reference)
            ),
            &token.secret,
        )?;
        let listed = listed
            .as_array()
            .ok_or(Error::Response("repository activity"))?;
        // The newest move comes first, and a branch can come back to a commit it had.
        Ok(listed
            .iter()
            .find(|move_| move_["ref"] == reference && move_["after"] == commit)
            .map(|move_| &move_["actor"])
            .filter(|actor| actor.is_object())
            .map(|actor| Mover {
                app: crate::webhook::app_of(actor),
            }))
    }

    /// Asks for a pull request, which is also what makes GitHub merge it for a test. From its REST documentation, "Get a
    /// pull request": "When you get, create, or edit a pull request, GitHub creates a merge commit to test whether the
    /// pull request can be automatically merged into the base branch." And: "The value of the `mergeable` attribute can be
    /// `true`, `false`, or `null`. If the value is `null`, then GitHub has started a background job to compute the
    /// mergeability. After giving the job time to complete, resubmit the request." "If `mergeable` is `true`, then
    /// `merge_commit_sha` will be the SHA of the _test_ merge commit." A push is not among what creates it, so without
    /// this request `refs/pull/N/merge` can stay as it was for ever.
    ///
    /// [`Error::Refused`]: the App may not read it.
    pub fn pull(
        &self,
        installation: u64,
        account: u64,
        repo: u64,
        number: u64,
        now_ms: i64,
    ) -> Result<Pull> {
        let read = [("pull_requests", "read")];
        let installed = self.installation(installation, now_ms)?;
        if !installed.grants("pull_requests", "read") {
            return Err(Error::Refused("the App lacks a permission"));
        }
        let token = self.token_of(&installed, account, Some(repo), now_ms, &read)?;
        // Its description alone may have 65,536 characters.
        let reply = self.http.send_json_bounded(
            "GET",
            &format!("{}/repositories/{repo}/pulls/{number}", self.endpoint),
            &token.secret,
            None,
            2 * 1024 * 1024,
        )?;
        match reply.status {
            200 => parse_pull(&reply.body, repo, number),
            403 | 404 if reply.rate_limit().is_none() => {
                Err(Error::Refused("the pull request cannot be read"))
            }
            _ => Err(reply.failure()),
        }
    }

    /// Ends an installation token. One that GitHub no longer knows has ended already.
    pub fn revoke(&self, token: &str) -> Result<()> {
        let reply = self.http.send_json(
            "DELETE",
            &format!("{}/installation/token", self.endpoint),
            token,
            None,
        )?;
        match reply.status {
            204 | 401 => Ok(()),
            _ => Err(reply.failure()),
        }
    }

    pub(crate) fn repository_token(
        &self,
        installation: u64,
        account: u64,
        repo: u64,
        remote: &str,
        now_ms: i64,
        permissions: &[(&str, &str)],
    ) -> Result<Token> {
        self.repository(installation, account, repo, remote, now_ms, permissions)
            .map(|(token, _)| token)
    }

    /// A token scoped to one repository, and what GitHub says of that repository, which is still
    /// the one the source is bound to.
    pub(crate) fn repository(
        &self,
        installation: u64,
        account: u64,
        repo: u64,
        remote: &str,
        now_ms: i64,
        permissions: &[(&str, &str)],
    ) -> Result<(Token, Value)> {
        if repo == 0 {
            return Err(Error::Response("installation access refused"));
        }
        let token = self.scoped_token(installation, account, Some(repo), now_ms, permissions)?;
        let repository = self.http.get_authenticated(
            &format!("{}/repositories/{repo}", self.endpoint),
            &token.secret,
        )?;
        if repository["id"].as_u64() != Some(repo)
            || repository["owner"]["id"].as_u64() != Some(account)
            || repository["clone_url"].as_str() != Some(remote)
        {
            return Err(Error::Response("repository identity or remote changed"));
        }
        Ok((token, repository))
    }

    /// An installation token scoped to one repository, or — with no repository — to everything the
    /// installation covers. Organization-scope runner registration names no repository, because
    /// the runner it registers belongs to the organization, not to one of its repositories.
    pub(crate) fn scoped_token(
        &self,
        installation: u64,
        account: u64,
        repository: Option<u64>,
        now_ms: i64,
        permissions: &[(&str, &str)],
    ) -> Result<Token> {
        let installed = self.installation(installation, now_ms)?;
        self.token_of(&installed, account, repository, now_ms, permissions)
    }

    fn token_of(
        &self,
        installed: &Installation,
        account: u64,
        repository: Option<u64>,
        now_ms: i64,
        permissions: &[(&str, &str)],
    ) -> Result<Token> {
        if installed.suspended || !installed.permissions_valid || installed.account_id != account {
            return Err(Error::Response("installation access refused"));
        }
        let granted: serde_json::Map<String, Value> = permissions
            .iter()
            .map(|(key, value)| ((*key).to_owned(), Value::from(*value)))
            .collect();
        let body = match repository {
            Some(repo) => json!({"repository_ids":[repo],"permissions":granted}),
            None => json!({"permissions":granted}),
        };
        let value = self.http.post_authenticated(
            &format!(
                "{}/app/installations/{}/access_tokens",
                self.endpoint, installed.id
            ),
            &self.jwt(now_ms)?,
            &body,
        )?;
        parse_token(&value, now_ms, permissions)
    }
}

fn parse_pull(v: &Value, repo: u64, number: u64) -> Result<Pull> {
    if v["number"].as_u64() != Some(number) || v["base"]["repo"]["id"].as_u64() != Some(repo) {
        return Err(Error::Response("pull request identity"));
    }
    let text = |value: &Value| {
        value
            .as_str()
            .filter(|text| valid_text(text, 512))
            .map(str::to_owned)
            .ok_or(Error::Response("pull request"))
    };
    Ok(Pull {
        open: match v["state"].as_str() {
            Some("open") => true,
            Some("closed") => false,
            _ => return Err(Error::Response("pull request state")),
        },
        head: text(&v["head"]["sha"])?,
        base: text(&v["base"]["ref"])?,
        updated_ms: v["updated_at"].as_str().and_then(unix_ms),
        mergeable: v["mergeable"]
            .as_bool()
            .filter(|mergeable| !mergeable || v["merge_commit_sha"].is_string()),
    })
}

fn parse_listed(repo: &Value) -> Result<InstallationRepo> {
    let text = |value: &Value, what: &'static str| -> Result<String> {
        value
            .as_str()
            .filter(|text| valid_text(text, 512))
            .map(str::to_owned)
            .ok_or(Error::Response(what))
    };
    let id = |value: &Value, what: &'static str| -> Result<u64> {
        value
            .as_u64()
            .filter(|id| *id > 0 && *id <= i64::MAX as u64)
            .ok_or(Error::Response(what))
    };
    Ok(InstallationRepo {
        id: id(&repo["id"], "repository id")?,
        owner: id(&repo["owner"]["id"], "repository owner")?,
        name: text(&repo["name"], "repository name")?,
        full_name: text(&repo["full_name"], "repository name")?,
        clone_url: text(&repo["clone_url"], "repository remote")?,
        default_branch: text(&repo["default_branch"], "repository default branch").ok(),
        private: repo["private"].as_bool().unwrap_or(true),
        fork: repo["fork"].as_bool().unwrap_or(false),
        archived: repo["archived"].as_bool().unwrap_or(false),
        pushed_ms: repo["pushed_at"].as_str().and_then(unix_ms),
    })
}

/// A time as GitHub writes it.
pub fn unix_ms(at: &str) -> Option<i64> {
    time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|at| at.unix_timestamp() * 1000)
}

/// `None` for an entry that cannot be told apart, placed in time or asked for again.
fn parse_delivery(v: &Value) -> Option<Delivery> {
    let text = |value: &Value, max: usize| {
        let text = value.as_str().filter(|text| valid_text(text, max));
        text.map(str::to_owned)
    };
    Some(Delivery {
        id: v["id"].as_u64()?,
        guid: text(&v["guid"], 128)?,
        again: v["redelivery"].as_bool().unwrap_or(false),
        event: text(&v["event"], 64),
        installation: v["installation_id"].as_u64(),
        repository: v["repository_id"].as_u64(),
        delivered_ms: v["delivered_at"].as_str().and_then(unix_ms)?,
        status: text(&v["status"], 200),
        status_code: v["status_code"].as_u64().unwrap_or(0) as u16,
    })
}

fn parse_installation(v: &Value, app: u64, id: u64) -> Result<Installation> {
    let account_id = v["account"]["id"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or(Error::Response("installation account"))?;
    let login = v["account"]["login"]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .ok_or(Error::Response("installation login"))?;
    let personal = match v["account"]["type"].as_str() {
        Some("User") => true,
        Some("Organization") => false,
        _ => return Err(Error::Response("installation account type")),
    };
    if v["id"].as_u64() != Some(id)
        || v["app_id"].as_u64() != Some(app)
        || v.get("suspended_at").is_none()
    {
        return Err(Error::Response("installation identity"));
    }
    Ok(Installation {
        id,
        account_id,
        login: login.into(),
        personal,
        suspended: !v["suspended_at"].is_null(),
        permissions_valid: matches!(
            v["permissions"]["contents"].as_str(),
            Some("read" | "write")
        ) && v["permissions"]["checks"].as_str() == Some("write"),
        actions_read: matches!(v["permissions"]["actions"].as_str(), Some("read" | "write")),
        registers_runners: if personal {
            v["permissions"]["administration"].as_str() == Some("write")
        } else {
            v["permissions"]["organization_self_hosted_runners"].as_str() == Some("write")
        },
        contents_write: v["permissions"]["contents"].as_str() == Some("write"),
        pull_requests_write: v["permissions"]["pull_requests"].as_str() == Some("write"),
        workflows_write: v["permissions"]["workflows"].as_str() == Some("write"),
        granted: v["permissions"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, access)| Some((name.clone(), access.as_str()?.to_owned())))
            .collect(),
        app_slug: v["app_slug"]
            .as_str()
            .filter(|slug| valid_slug(slug))
            .map(str::to_owned),
    })
}

fn parse_token(v: &Value, now_ms: i64, requested: &[(&str, &str)]) -> Result<Token> {
    let secret = v["token"]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 4096
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
        .ok_or(Error::Response("installation token"))?;
    let permissions = v["permissions"]
        .as_object()
        .ok_or(Error::Response("token permissions"))?;
    let allows_metadata = permissions
        .iter()
        .all(|(key, _)| key == "metadata" || requested.iter().any(|(k, _)| k == key));
    let exact = requested
        .iter()
        .all(|(key, value)| permissions.get(*key).and_then(Value::as_str) == Some(*value));
    if !allows_metadata || !exact {
        return Err(Error::Response("token permission scope"));
    }
    let expiry = v["expires_at"]
        .as_str()
        .ok_or(Error::Response("token expiry"))?;
    let expires_ms =
        time::OffsetDateTime::parse(expiry, &time::format_description::well_known::Rfc3339)
            .map_err(|_| Error::Response("token expiry"))?
            .unix_timestamp_nanos()
            / 1_000_000;
    let expires_ms = i64::try_from(expires_ms).map_err(|_| Error::Response("token expiry"))?;
    if expires_ms <= now_ms + 60_000 || expires_ms > now_ms + 3_660_000 {
        return Err(Error::Response("token lifetime"));
    }
    Ok(Token {
        secret: secret.into(),
        expires_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installation_identity_permissions_and_account_types() {
        let mut v = json!({"id":4,"app_id":2,"account":{"id":9,"login":"sample","type":"Organization"},"suspended_at":null,"permissions":{"contents":"read","checks":"write"}});
        assert!(!parse_installation(&v, 2, 4).unwrap().personal);
        v["account"]["type"] = json!("User");
        assert!(parse_installation(&v, 2, 4).unwrap().personal);
        assert!(parse_installation(&v, 3, 4).is_err());
        v["permissions"]["checks"] = json!("read");
        assert!(!parse_installation(&v, 2, 4).unwrap().permissions_valid);
        v["suspended_at"] = json!("2026-09-14T00:00:00Z");
        assert!(parse_installation(&v, 2, 4).unwrap().suspended);
    }

    #[test]
    fn runner_mode_permissions_follow_the_account_kind() {
        let mut v = json!({"id":4,"app_id":2,"account":{"id":9,"login":"sample","type":"Organization"},"suspended_at":null,"permissions":{"contents":"read","checks":"write","actions":"read","organization_self_hosted_runners":"write"}});
        let org = parse_installation(&v, 2, 4).unwrap();
        assert!(org.actions_read && org.registers_runners && !org.personal);
        // A personal namespace has no organization to register a runner in: the
        // organization grant alone is not enough there, administration write is.
        v["account"]["type"] = json!("User");
        let personal = parse_installation(&v, 2, 4).unwrap();
        assert!(personal.actions_read && !personal.registers_runners && personal.personal);
        v["permissions"]["administration"] = json!("write");
        assert!(parse_installation(&v, 2, 4).unwrap().registers_runners);
        v["permissions"]["actions"] = json!("write");
        // Write includes read, and an App whose jobs may start workflows has it.
        assert!(parse_installation(&v, 2, 4).unwrap().actions_read);
        v["permissions"].as_object_mut().unwrap().remove("actions");
        let without = parse_installation(&v, 2, 4).unwrap();
        assert!(!without.actions_read && without.registers_runners);
    }

    #[test]
    fn label_change_writes_are_read_from_the_same_snapshot_in_both_namespaces() {
        let mut v = json!({"id":4,"app_id":2,"account":{"id":9,"login":"sample","type":"Organization"},"suspended_at":null,"permissions":{"contents":"write","checks":"write","pull_requests":"write","workflows":"write"}});
        let org = parse_installation(&v, 2, 4).unwrap();
        assert!(org.contents_write && org.pull_requests_write && org.workflows_write);
        // A personal namespace is asked for the same three: they are repository permissions.
        v["account"]["type"] = json!("User");
        let personal = parse_installation(&v, 2, 4).unwrap();
        assert!(personal.personal && personal.contents_write);
        v["permissions"]["contents"] = json!("read");
        v["permissions"]["pull_requests"] = json!("read");
        let base = parse_installation(&v, 2, 4).unwrap();
        assert!(base.permissions_valid && !base.contents_write && !base.pull_requests_write);
        assert!(base.workflows_write, "each grant is read on its own");
        v["permissions"]
            .as_object_mut()
            .unwrap()
            .remove("workflows");
        assert!(!parse_installation(&v, 2, 4).unwrap().workflows_write);
    }
    #[test]
    fn token_is_read_only_short_lived_and_debug_redacted() {
        let now = 1_789_344_000_000;
        let mut v = json!({"token":"ghs_private_value","expires_at":"2026-09-14T01:00:00Z","permissions":{"contents":"read","metadata":"read"}});
        let source = [("contents", "read")];
        let token = parse_token(&v, now, &source).unwrap();
        assert!(!format!("{token:?}").contains("private"));
        v["permissions"]["checks"] = json!("write");
        assert!(parse_token(&v, now, &source).is_err());
        v["permissions"].as_object_mut().unwrap().remove("checks");
        assert!(parse_token(&v, token.expires_ms, &source).is_err());
        assert!(parse_token(&v, now, &[("checks", "write")]).is_err());
        v["permissions"] = json!({"checks":"write","metadata":"read"});
        assert!(parse_token(&v, now, &[("checks", "write")]).is_ok());
        assert!(parse_token(&v, now, &source).is_err());
        v["permissions"] = json!({"checks":"write","contents":"read","metadata":"read"});
        assert!(parse_token(&v, now, &[("checks", "write")]).is_err());
    }
}
