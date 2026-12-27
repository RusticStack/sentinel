//! A repository's workflow files as GitHub holds them, and the pull requests that change its files.
//!
//! Files are read as Git objects at a commit, so what is analysed is what is changed: a tree names
//! each file's mode, which the change keeps, and a blob is read by its id, whatever its name is.
//! Each change has a branch of its own ([`Description::branch`]), the only ref it writes, and only while
//! that branch's head is a commit written here.

use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use crate::{
    Error, Result,
    app::{App, Token, valid_page},
    checks::{percent_encode, repository_path},
};

/// The branch the runner label change is committed to.
pub const BRANCH: &str = "sentinel/runner-labels";
/// The branch a repository's first pipeline is committed to.
pub const PIPELINE_BRANCH: &str = "sentinel/first-pipeline";
const DIRECTORY: [&str; 2] = [".github", "workflows"];

/// The workflow files one read covers.
pub const MAX_FILES: usize = 128;
/// The largest workflow read: what the analyzer reads.
pub const MAX_FILE_BYTES: u64 = 256 * 1024;
/// All workflows together, and so the largest change.
pub const MAX_TOTAL_BYTES: u64 = 8 << 20;
/// How long one read of a repository's workflows may take in all.
const READ_TIME: Duration = Duration::from_secs(60);

/// A blob as GitHub answers it: base64 with a line break every 60 characters, in JSON.
const BLOB_BODY: u64 = MAX_FILE_BYTES * 3 / 2 + 16 * 1024;
/// A tree, which names a few hundred bytes for each entry of a directory.
const TREE_BODY: u64 = 4 << 20;
/// A commit or a pull request; the latter repeats its text and describes both repositories.
const BODY: u64 = 512 * 1024;
/// The file texts of a change, escaped as JSON.
const MAX_REQUEST: usize = 2 * MAX_TOTAL_BYTES as usize;
/// GitHub's own bound on a pull request's text is 65,536 characters.
pub const MAX_DESCRIPTION: usize = 60 * 1024;

const READ: &[(&str, &str)] = &[("contents", "read")];
const WRITE_FILES: &[(&str, &str)] = &[("contents", "write"), ("pull_requests", "write")];
/// GitHub asks for `workflows` beside `contents` when a commit touches a workflow file.
const WRITE: &[(&str, &str)] = &[
    ("contents", "write"),
    ("pull_requests", "write"),
    ("workflows", "write"),
];

/// The last line of a commit written here: the tree it was written with. A commit without it, or
/// with another tree, is someone else's.
const TREE_TRAILER: &str = "Sentinel-Tree: ";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    /// A pull request that touches no workflow.
    WriteFiles,
    Write,
}

/// One repository, and the token scoped to it.
pub struct Repository {
    token: Token,
    owner: String,
    /// `/repos/{owner}/{name}`.
    path: String,
    pub default_branch: String,
    pub private: bool,
}

/// One commit's root tree and its workflow directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub commit: String,
    tree: String,
    /// The id of the `.github/workflows` tree; equal ids are equal files.
    pub workflows: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub path: String,
    mode: String,
    /// The text, or why it was not read.
    pub text: std::result::Result<String, &'static str>,
}

/// A file as a change leaves it.
#[derive(Clone, Copy, Debug)]
pub struct Edit<'a> {
    pub path: &'a str,
    pub mode: &'a str,
    pub text: &'a str,
}

impl File {
    /// The file with another text and the mode it has.
    pub fn with<'a>(&'a self, text: &'a str) -> Edit<'a> {
        Edit {
            path: &self.path,
            mode: &self.mode,
            text,
        }
    }
}

/// Where the change goes, and what its pull request says.
#[derive(Clone, Copy, Debug)]
pub struct Description<'a> {
    pub branch: &'a str,
    pub title: &'a str,
    pub body: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pull {
    pub number: u64,
    pub url: String,
    /// The commit the change's branch holds.
    pub head: String,
    /// Whether this call opened it, rather than updating the one the branch had.
    pub opened: bool,
}

struct Commit {
    sha: String,
    tree: String,
    parent: Option<String>,
    ours: bool,
}

pub fn commit_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn id(value: &Value) -> Result<String> {
    value
        .as_str()
        .filter(|sha| commit_id(sha))
        .map(str::to_owned)
        .ok_or(Error::Response("object id"))
}

fn decoded(blob: &Value) -> Result<Vec<u8>> {
    if blob["encoding"] != "base64" {
        return Err(Error::Response("blob encoding"));
    }
    let mut encoded = blob["content"]
        .as_str()
        .ok_or(Error::Response("blob content"))?
        .as_bytes()
        .to_vec();
    encoded.retain(|b| !b.is_ascii_whitespace());
    STANDARD
        .decode(encoded)
        .map_err(|_| Error::Response("blob content"))
}

impl App {
    /// The repository a source is bound to, with a token that can do `access` and nothing more.
    pub fn workflow_repository(
        &self,
        installation: u64,
        account: u64,
        repo: u64,
        remote: &str,
        now_ms: i64,
        access: Access,
    ) -> Result<Repository> {
        let (owner, name) = repository_path(remote).ok_or(Error::Config("remote"))?;
        let permissions = match access {
            Access::Read => READ,
            Access::WriteFiles => WRITE_FILES,
            Access::Write => WRITE,
        };
        let (token, stated) =
            self.repository(installation, account, repo, remote, now_ms, permissions)?;
        let default_branch = stated["default_branch"]
            .as_str()
            .filter(|b| !b.is_empty() && b.len() <= 255 && !b.chars().any(char::is_control))
            .ok_or(Error::Response("repository default branch"))?;
        Ok(Repository {
            token,
            path: format!("/repos/{owner}/{name}"),
            owner,
            default_branch: default_branch.to_owned(),
            private: stated["private"]
                .as_bool()
                .ok_or(Error::Response("repository visibility"))?,
        })
    }

    /// The commit the default branch holds.
    pub fn default_head(&self, repository: &Repository) -> Result<String> {
        self.branch(repository, &repository.default_branch)?
            .ok_or(Error::Response("default branch"))
    }

    /// `None` for a commit the repository does not hold.
    pub fn snapshot(&self, repository: &Repository, commit: &str) -> Result<Option<Snapshot>> {
        if !commit_id(commit) {
            return Err(Error::Config("commit"));
        }
        let Some(commit) = self.commit(repository, commit)? else {
            return Ok(None);
        };
        let mut workflows = Some(commit.tree.clone());
        for name in DIRECTORY {
            let Some(parent) = &workflows else {
                break;
            };
            workflows = self
                .tree(repository, parent)?
                .iter()
                .find(|entry| entry["path"] == name && entry["type"] == "tree")
                .map(|entry| id(&entry["sha"]))
                .transpose()?;
        }
        Ok(Some(Snapshot {
            commit: commit.sha,
            tree: commit.tree,
            workflows,
        }))
    }

    /// Whether a snapshot has something at a path.
    pub fn holds(&self, repository: &Repository, snapshot: &Snapshot, path: &str) -> Result<bool> {
        let mut at = snapshot.tree.clone();
        let mut parts = path.split('/').peekable();
        while let Some(name) = parts.next() {
            let entries = self.tree(repository, &at)?;
            let Some(entry) = entries.iter().find(|entry| entry["path"] == name) else {
                return Ok(false);
            };
            if parts.peek().is_none() || entry["type"] != "tree" {
                return Ok(true);
            }
            at = id(&entry["sha"])?;
        }
        Ok(true)
    }

    /// The workflow files of a snapshot, in path order. One that cannot be read says why, and does
    /// not hide the others.
    pub fn workflow_files(
        &self,
        repository: &Repository,
        snapshot: &Snapshot,
    ) -> Result<Vec<File>> {
        let Some(directory) = &snapshot.workflows else {
            return Ok(Vec::new());
        };
        let started = Instant::now();
        let mut files = Vec::new();
        let mut total = 0;
        for entry in self.tree(repository, directory)? {
            let name = entry["path"].as_str().ok_or(Error::Response("tree"))?;
            if entry["type"] != "blob" || !(name.ends_with(".yml") || name.ends_with(".yaml")) {
                continue;
            }
            if files.len() == MAX_FILES {
                return Err(Error::Response("workflow count"));
            }
            let mode = entry["mode"].as_str().ok_or(Error::Response("tree"))?;
            let size = entry["size"].as_u64().ok_or(Error::Response("tree"))?;
            let text = if !matches!(mode, "100644" | "100755") {
                Err("a symbolic link is not read")
            } else if size > MAX_FILE_BYTES {
                Err("the file is larger than 256 KiB")
            } else {
                total += size;
                if total > MAX_TOTAL_BYTES {
                    return Err(Error::Response("workflow size"));
                }
                if started.elapsed() > READ_TIME {
                    return Err(Error::Transport("timed out".to_owned()));
                }
                let path = format!("/git/blobs/{}", id(&entry["sha"])?);
                let blob = self.get(repository, &path, BLOB_BODY)?;
                let blob = blob.ok_or(Error::Response("blob"))?;
                String::from_utf8(decoded(&blob)?).map_err(|_| "the file is not UTF-8")
            };
            files.push(File {
                path: format!("{}/{}/{name}", DIRECTORY[0], DIRECTORY[1]),
                mode: mode.to_owned(),
                text,
            });
        }
        files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        Ok(files)
    }

    /// Makes the change's branch exactly `base` with `changed` in it, in one commit, and opens its pull
    /// request or updates the one it has. The same change twice writes one commit.
    ///
    /// A branch whose head was not written here is refused rather than overwritten. GitHub's API
    /// has no compare-and-swap on a ref, so a commit pushed between that check and the update two
    /// requests later is not seen.
    pub fn propose(
        &self,
        repository: &Repository,
        base: &Snapshot,
        changed: &[Edit<'_>],
        description: Description<'_>,
    ) -> Result<Pull> {
        let branch = description.branch;
        if repository.default_branch == branch {
            return Err(Error::Refused("the default branch is the change's own"));
        }
        let entries: Vec<Value> = changed
            .iter()
            .map(|edit| {
                json!({"path": edit.path, "mode": edit.mode, "type": "blob", "content": edit.text})
            })
            .collect();
        let tree = self.post(
            repository,
            "/git/trees",
            &json!({"base_tree": base.tree, "tree": entries}),
            TREE_BODY,
            "the tree",
        )?;
        let tree = id(&tree["sha"])?;

        let held = match self.branch(repository, branch)? {
            Some(head) => self.commit(repository, &head)?,
            None => None,
        };
        if held.as_ref().is_some_and(|held| !held.ours) {
            return Err(Error::Refused(BRANCH_CHANGED));
        }
        let head = match held {
            Some(held) if held.tree == tree && held.parent.as_ref() == Some(&base.commit) => {
                held.sha
            }
            held => {
                let message = format!("{}\n\n{TREE_TRAILER}{tree}\n", description.title);
                let commit = self.post(
                    repository,
                    "/git/commits",
                    &json!({"message": message, "tree": tree, "parents": [base.commit]}),
                    BODY,
                    "the commit",
                )?;
                let commit = id(&commit["sha"])?;
                if held.is_some() {
                    self.send(
                        repository,
                        "PATCH",
                        &format!("/git/refs/heads/{branch}"),
                        &json!({"sha": commit, "force": true}),
                        BODY,
                        "the branch",
                    )?;
                } else {
                    self.post(
                        repository,
                        "/git/refs",
                        &json!({"ref": format!("refs/heads/{branch}"), "sha": commit}),
                        BODY,
                        "the branch",
                    )?;
                }
                commit
            }
        };
        self.publish(repository, head, description)
    }

    fn publish(
        &self,
        repository: &Repository,
        head: String,
        description: Description<'_>,
    ) -> Result<Pull> {
        let query = format!(
            "/pulls?state=open&per_page=1&head={}:{}",
            repository.owner, description.branch
        );
        let open = self
            .get(repository, &query, BODY)?
            .ok_or(Error::Response("pull requests"))?;
        let open = open
            .as_array()
            .ok_or(Error::Response("pull requests"))?
            .first();
        let mut text = json!({
            "title": description.title,
            "body": description.body,
            "base": repository.default_branch,
        });
        let pull = match open {
            Some(open) => {
                let number = open["number"]
                    .as_u64()
                    .ok_or(Error::Response("pull request number"))?;
                self.send(
                    repository,
                    "PATCH",
                    &format!("/pulls/{number}"),
                    &text,
                    BODY,
                    "the pull request",
                )?
            }
            None => {
                text["head"] = json!(description.branch);
                self.post(repository, "/pulls", &text, BODY, "the pull request")?
            }
        };
        Ok(Pull {
            number: pull["number"]
                .as_u64()
                .ok_or(Error::Response("pull request number"))?,
            url: pull["html_url"]
                .as_str()
                .filter(|url| valid_page(url))
                .ok_or(Error::Response("pull request page"))?
                .to_owned(),
            head,
            opened: open.is_none(),
        })
    }

    fn branch(&self, repository: &Repository, name: &str) -> Result<Option<String>> {
        let name: Vec<String> = name.split('/').map(percent_encode).collect();
        let path = format!("/git/ref/heads/{}", name.join("/"));
        self.get(repository, &path, BODY)?
            .map(|found| id(&found["object"]["sha"]))
            .transpose()
    }

    fn commit(&self, repository: &Repository, commit: &str) -> Result<Option<Commit>> {
        let Some(found) = self.get(repository, &format!("/git/commits/{commit}"), BODY)? else {
            return Ok(None);
        };
        let tree = id(&found["tree"]["sha"])?;
        let written = found["message"]
            .as_str()
            .and_then(|message| message.trim_end().lines().last())
            .and_then(|line| line.strip_prefix(TREE_TRAILER));
        Ok(Some(Commit {
            sha: id(&found["sha"])?,
            ours: written == Some(tree.as_str()),
            tree,
            parent: match found["parents"].as_array().map(Vec::as_slice) {
                Some([only]) => Some(id(&only["sha"])?),
                _ => None,
            },
        }))
    }

    fn tree(&self, repository: &Repository, tree: &str) -> Result<Vec<Value>> {
        let mut found = self
            .get(repository, &format!("/git/trees/{tree}"), TREE_BODY)?
            .ok_or(Error::Response("tree"))?;
        if found["truncated"] != false {
            return Err(Error::Response("tree size"));
        }
        match found["tree"].take() {
            Value::Array(entries) => Ok(entries),
            _ => Err(Error::Response("tree")),
        }
    }

    /// `None` for a `404`.
    fn get(&self, repository: &Repository, path: &str, max_body: u64) -> Result<Option<Value>> {
        let url = format!("{}{}{path}", self.endpoint, repository.path);
        let reply =
            self.http
                .send_json_bounded("GET", &url, &repository.token.secret, None, max_body)?;
        match reply.status {
            200 => Ok(Some(reply.body)),
            404 => Ok(None),
            _ => Err(reply.failure()),
        }
    }

    fn post(
        &self,
        repository: &Repository,
        path: &str,
        body: &Value,
        max_body: u64,
        what: &'static str,
    ) -> Result<Value> {
        self.send(repository, "POST", path, body, max_body, what)
    }

    /// A write GitHub declines for a reason a person has to settle is [`Error::Refused`], naming
    /// `what` it declined.
    fn send(
        &self,
        repository: &Repository,
        method: &str,
        path: &str,
        body: &Value,
        max_body: u64,
        what: &'static str,
    ) -> Result<Value> {
        let url = format!("{}{}{path}", self.endpoint, repository.path);
        let secret = &repository.token.secret;
        let reply =
            self.http
                .send_json_at_most(method, &url, secret, Some(body), MAX_REQUEST, max_body)?;
        match reply.status {
            200 | 201 => Ok(reply.body),
            403 if reply.rate_limit().is_none() => Err(Error::Refused(what)),
            409 | 422 => Err(Error::Refused(what)),
            _ => Err(reply.failure()),
        }
    }
}

/// [`Error::Refused`] when the change's branch holds a commit that was not written here.
pub const BRANCH_CHANGED: &str = "the branch holds someone else's commit";
