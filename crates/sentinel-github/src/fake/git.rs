//! The Git database and pull request endpoints, answered in the shapes GitHub documents
//! ([git](https://docs.github.com/rest/git), [pulls](https://docs.github.com/rest/pulls)).
//! `tests/recorded.rs` holds these answers to recorded ones, so a client that reads the fake reads
//! GitHub.

use std::collections::{BTreeMap, HashMap};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::{Answer, not_found};

const API: &str = "https://api.github.com";

/// A path's mode and the id of its blob.
type Files = BTreeMap<String, (String, String)>;

struct Commit {
    tree: String,
    parents: Vec<String>,
    message: String,
}

struct Pull {
    repository: String,
    facts: Published,
    /// The head and the base that the test merge was made of.
    tested: Option<[Option<String>; 2]>,
}

/// A pull request as a test reads it back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub number: u64,
    pub state: String,
    pub branch: String,
    pub base: String,
    pub title: String,
    pub body: String,
}

#[derive(Default)]
pub(super) struct Git {
    blobs: HashMap<String, Vec<u8>>,
    /// The files under every root tree.
    roots: HashMap<String, Files>,
    /// Each tree's own entries: name, mode, id.
    trees: HashMap<String, Vec<(String, String, String)>>,
    commits: HashMap<String, Commit>,
    /// `owner/repo:branch` to its commit.
    refs: HashMap<String, String>,
    protected: Vec<String>,
    pulls: Vec<Pull>,
}

pub(super) struct Request<'a> {
    pub method: &'a str,
    /// `owner/repo`.
    pub repository: String,
    /// The path below `/repos/{owner}/{repo}/`.
    pub parts: &'a [&'a str],
    pub query: HashMap<String, String>,
    pub body: Value,
    /// What the token was minted to carry.
    pub permissions: &'a Value,
    pub port: u16,
}

impl Request<'_> {
    fn may(&self, permission: &str, access: &str) -> bool {
        match self.permissions[permission].as_str() {
            Some("write") => true,
            Some(held) => held == access,
            None => false,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{API}/repos/{}/{path}", self.repository)
    }
}

/// GitHub's error body.
pub(super) fn refusal(status: u16, message: &str) -> Answer {
    let body = json!({
        "message": message,
        "documentation_url": "https://docs.github.com/rest",
        "status": status.to_string(),
    });
    (status, None, body.to_string())
}

fn ok(status: u16, body: &Value) -> Answer {
    (status, None, body.to_string())
}

/// An object id: hex, and the same for the same input, as Git's own is.
fn sha(of: &str) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, of.as_bytes());
    sentinel_core::hex::encode(&digest.as_ref()[..20])
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

impl Git {
    fn blob(&mut self, content: &[u8]) -> String {
        let id = sha(&format!("blob\0{}", STANDARD.encode(content)));
        self.blobs.insert(id.clone(), content.to_vec());
        id
    }

    /// Stores the trees of `files` and returns the root's id.
    fn root(&mut self, files: Files) -> String {
        let id = self.tree(&files);
        self.roots.insert(id.clone(), files);
        id
    }

    fn tree(&mut self, files: &Files) -> String {
        let mut entries: Vec<(String, String, String)> = Vec::new();
        let mut directories: BTreeMap<&str, Files> = BTreeMap::new();
        for (path, file) in files {
            match path.split_once('/') {
                Some((directory, rest)) => {
                    directories
                        .entry(directory)
                        .or_default()
                        .insert(rest.to_owned(), file.clone());
                }
                None => entries.push((path.clone(), file.0.clone(), file.1.clone())),
            }
        }
        for (directory, files) in directories {
            let id = self.tree(&files);
            entries.push((directory.to_owned(), "040000".to_owned(), id));
        }
        entries.sort();
        let id = sha(&format!("tree\0{entries:?}"));
        self.trees.insert(id.clone(), entries);
        id
    }

    pub(super) fn commit(&mut self, repository: &str, commit: &str, files: &[(&str, &str, &[u8])]) {
        let readme = self.blob(repository.as_bytes());
        let mut tree = Files::from([("README.md".to_owned(), ("100644".to_owned(), readme))]);
        for (name, mode, content) in files {
            let blob = self.blob(content);
            tree.insert(
                format!(".github/workflows/{name}"),
                ((*mode).to_owned(), blob),
            );
        }
        let tree = self.root(tree);
        self.commits.insert(
            commit.to_owned(),
            Commit {
                tree,
                parents: vec![sha("parent")],
                message: "A person's commit".to_owned(),
            },
        );
    }

    pub(super) fn push(&mut self, repository: &str, branch: &str, commit: &str) {
        self.refs
            .insert(format!("{repository}:{branch}"), commit.to_owned());
    }

    pub(super) fn protect(&mut self, branch: &str) {
        self.protected.push(branch.to_owned());
    }

    pub(super) fn branch(&self, repository: &str, branch: &str) -> Option<String> {
        self.refs.get(&format!("{repository}:{branch}")).cloned()
    }

    pub(super) fn files(&self, commit: &str) -> Vec<(String, String, String)> {
        let root = &self.roots[&self.commits[commit].tree];
        root.iter()
            .map(|(path, (mode, blob))| {
                let text = String::from_utf8_lossy(&self.blobs[blob]).into_owned();
                (path.clone(), mode.clone(), text)
            })
            .collect()
    }

    pub(super) fn facts(&self, commit: &str) -> (Vec<String>, String) {
        let commit = &self.commits[commit];
        (commit.parents.clone(), commit.message.clone())
    }

    pub(super) fn pull_requests(&self) -> Vec<Published> {
        self.pulls.iter().map(|pull| pull.facts.clone()).collect()
    }

    pub(super) fn open(&mut self, repository: &str, branch: &str, base: &str) -> u64 {
        let number = self.pulls.len() as u64 + 1;
        self.pulls.push(Pull {
            repository: repository.to_owned(),
            facts: Published {
                number,
                state: "open".to_owned(),
                branch: branch.to_owned(),
                base: base.to_owned(),
                title: "A change".to_owned(),
                body: String::new(),
            },
            tested: None,
        });
        number
    }

    pub(super) fn close(&mut self, number: u64) {
        for pull in &mut self.pulls {
            if pull.facts.number == number {
                pull.facts.state = "closed".to_owned();
            }
        }
    }

    pub(super) fn route(&mut self, request: &Request<'_>) -> Option<Answer> {
        let writes = request.method != "GET";
        let (permission, access) = match (request.parts.first(), writes) {
            (Some(&"git"), false) => ("contents", "read"),
            (Some(&"git"), true) => ("contents", "write"),
            (Some(&"pulls"), false) => ("pull_requests", "read"),
            (Some(&"pulls"), true) => ("pull_requests", "write"),
            _ => return None,
        };
        if !request.may(permission, access) {
            return Some(refusal(403, "Resource not accessible by integration"));
        }
        Some(match (request.method, request.parts) {
            ("GET", ["git", "ref", "heads", branch @ ..]) => {
                let branch = branch.join("/");
                match self.branch(&request.repository, &branch) {
                    Some(commit) => ok(200, &reference(request, &branch, &commit)),
                    None => not_found(),
                }
            }
            ("GET", ["git", "commits", commit]) => match self.commits.get(*commit) {
                Some(found) => ok(200, &commit_json(request, commit, found)),
                None => not_found(),
            },
            ("GET", ["git", "trees", tree]) => match self.trees.contains_key(*tree) {
                true => ok(200, &self.tree_json(request, tree)),
                false => not_found(),
            },
            ("GET", ["git", "blobs", blob]) => match self.blobs.get(*blob) {
                Some(content) => ok(200, &blob_json(request, blob, content)),
                None => not_found(),
            },
            ("POST", ["git", "trees"]) => self.write_tree(request),
            ("POST", ["git", "commits"]) => {
                let commit = Commit {
                    tree: text(&request.body["tree"]),
                    parents: request.body["parents"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(text)
                        .collect(),
                    message: text(&request.body["message"]),
                };
                if !self.trees.contains_key(&commit.tree) {
                    return Some(refusal(422, "Tree SHA does not exist"));
                }
                // A commit records its time, so the same one twice is two commits.
                let id = sha(&format!(
                    "commit\0{}\0{:?}\0{}\0{}",
                    commit.tree,
                    commit.parents,
                    commit.message,
                    self.commits.len()
                ));
                let answer = ok(201, &commit_json(request, &id, &commit));
                self.commits.insert(id, commit);
                answer
            }
            ("POST", ["git", "refs"]) => {
                let name = text(&request.body["ref"]);
                let Some(branch) = name.strip_prefix("refs/heads/") else {
                    return Some(refusal(422, "Reference name must start with 'refs/'."));
                };
                if self.branch(&request.repository, branch).is_some() {
                    return Some(refusal(422, "Reference already exists"));
                }
                self.move_ref(request, branch, 201)
            }
            ("PATCH", ["git", "refs", "heads", branch @ ..]) => {
                let branch = branch.join("/");
                let Some(held) = self.branch(&request.repository, &branch) else {
                    return Some(refusal(422, "Reference does not exist"));
                };
                let ahead = self
                    .commits
                    .get(&text(&request.body["sha"]))
                    .is_some_and(|commit| commit.parents.contains(&held));
                if !ahead && request.body["force"] != true {
                    return Some(refusal(422, "Update is not a fast forward"));
                }
                self.move_ref(request, &branch, 200)
            }
            ("GET", ["pulls"]) => {
                let is = |key: &str, value: &str| {
                    request.query.get(key).is_none_or(|asked| asked == value)
                };
                let owner = request.repository.split('/').next().unwrap_or_default();
                let open: Vec<Value> = self
                    .pulls
                    .iter()
                    .filter(|pull| {
                        pull.repository == request.repository
                            && is("state", &pull.facts.state)
                            && is("head", &format!("{owner}:{}", pull.facts.branch))
                    })
                    .map(|pull| self.pull_json(request, &pull.facts))
                    .collect();
                ok(200, &Value::Array(open))
            }
            ("POST", ["pulls"]) => {
                let facts = Published {
                    number: self.pulls.len() as u64 + 1,
                    state: "open".to_owned(),
                    branch: text(&request.body["head"]),
                    base: text(&request.body["base"]),
                    title: text(&request.body["title"]),
                    body: text(&request.body["body"]),
                };
                let duplicate = self.pulls.iter().any(|pull| {
                    pull.repository == request.repository
                        && pull.facts.state == "open"
                        && pull.facts.branch == facts.branch
                });
                if duplicate
                    || self.branch(&request.repository, &facts.branch).is_none()
                    || self.branch(&request.repository, &facts.base).is_none()
                {
                    return Some(refusal(422, "Validation Failed"));
                }
                let answer = ok(201, &self.pull_json(request, &facts));
                self.pulls.push(Pull {
                    repository: request.repository.clone(),
                    facts,
                    tested: None,
                });
                answer
            }
            ("PATCH", ["pulls", number]) => {
                let found = self.pulls.iter_mut().find(|pull| {
                    pull.repository == request.repository
                        && pull.facts.number.to_string() == *number
                });
                let Some(pull) = found else {
                    return Some(not_found());
                };
                for (key, field) in [
                    ("title", &mut pull.facts.title),
                    ("body", &mut pull.facts.body),
                    ("base", &mut pull.facts.base),
                    ("state", &mut pull.facts.state),
                ] {
                    if let Some(value) = request.body[key].as_str() {
                        value.clone_into(field);
                    }
                }
                let facts = pull.facts.clone();
                ok(200, &self.pull_json(request, &facts))
            }
            _ => return None,
        })
    }

    /// "Get a pull request": reading it starts the test merge, and says `null` until that is done, here by the next time.
    /// A push to either branch asks for another one.
    pub(super) fn read_pull(&mut self, request: &Request<'_>, number: &str, id: u64) -> Answer {
        if !request.may("pull_requests", "read") {
            return refusal(403, "Resource not accessible by integration");
        }
        let Some(at) = self.pulls.iter().position(|pull| {
            pull.repository == request.repository && pull.facts.number.to_string() == number
        }) else {
            return not_found();
        };
        let facts = self.pulls[at].facts.clone();
        let sides = [&facts.branch, &facts.base].map(|b| self.branch(&request.repository, b));
        let mut answer = self.pull_json(request, &facts);
        answer["base"]["repo"] = json!({"id": id});
        answer["mergeable"] = Value::Null;
        answer["merge_commit_sha"] = Value::Null;
        if self.pulls[at].tested.as_ref() == Some(&sides) {
            answer["mergeable"] = json!(true);
            answer["merge_commit_sha"] = json!(sha(&format!("merge\0{sides:?}")));
        }
        self.pulls[at].tested = Some(sides);
        ok(200, &answer)
    }

    fn write_tree(&mut self, request: &Request<'_>) -> Answer {
        let Some(mut files) = self.roots.get(&text(&request.body["base_tree"])).cloned() else {
            return refusal(422, "base_tree is not a valid tree oid");
        };
        for entry in request.body["tree"].as_array().into_iter().flatten() {
            let path = text(&entry["path"]);
            if path.starts_with(".github/workflows/") && !request.may("workflows", "write") {
                return refusal(403, "Resource not accessible by integration");
            }
            let blob = self.blob(text(&entry["content"]).as_bytes());
            files.insert(path, (text(&entry["mode"]), blob));
        }
        let tree = self.root(files);
        ok(201, &self.tree_json(request, &tree))
    }

    fn move_ref(&mut self, request: &Request<'_>, branch: &str, status: u16) -> Answer {
        let commit = text(&request.body["sha"]);
        if !self.commits.contains_key(&commit) {
            return refusal(422, "Object does not exist");
        }
        if self.protected.iter().any(|held| held == branch) {
            return refusal(422, "Cannot update this protected ref.");
        }
        self.push(&request.repository, branch, &commit);
        ok(status, &reference(request, branch, &commit))
    }

    fn tree_json(&self, request: &Request<'_>, tree: &str) -> Value {
        let entries: Vec<Value> = self.trees[tree]
            .iter()
            .map(|(name, mode, id)| {
                let mut entry = json!({"path": name, "mode": mode, "sha": id});
                match self.blobs.get(id) {
                    Some(content) => {
                        entry["type"] = json!("blob");
                        entry["size"] = json!(content.len());
                        entry["url"] = json!(request.url(&format!("git/blobs/{id}")));
                    }
                    None => {
                        entry["type"] = json!("tree");
                        entry["url"] = json!(request.url(&format!("git/trees/{id}")));
                    }
                }
                entry
            })
            .collect();
        json!({
            "sha": tree,
            "url": request.url(&format!("git/trees/{tree}")),
            "tree": entries,
            "truncated": false,
        })
    }

    fn pull_json(&self, request: &Request<'_>, facts: &Published) -> Value {
        let side = |branch: &str| {
            json!({
                "label": format!("{}:{branch}", request.repository.split('/').next().unwrap_or_default()),
                "ref": branch,
                "sha": self.branch(&request.repository, branch),
            })
        };
        json!({
            "url": request.url(&format!("pulls/{}", facts.number)),
            "id": facts.number,
            "html_url": format!(
                "http://127.0.0.1:{}/{}/pull/{}",
                request.port, request.repository, facts.number
            ),
            "number": facts.number,
            "state": facts.state,
            "locked": false,
            "title": facts.title,
            "body": facts.body,
            "draft": false,
            "head": side(&facts.branch),
            "base": side(&facts.base),
        })
    }
}

fn reference(request: &Request<'_>, branch: &str, commit: &str) -> Value {
    json!({
        "ref": format!("refs/heads/{branch}"),
        "node_id": "REF",
        "url": request.url(&format!("git/refs/heads/{branch}")),
        "object": {
            "sha": commit,
            "type": "commit",
            "url": request.url(&format!("git/commits/{commit}")),
        },
    })
}

fn commit_json(request: &Request<'_>, id: &str, commit: &Commit) -> Value {
    let parents: Vec<Value> = commit
        .parents
        .iter()
        .map(|parent| {
            json!({
                "sha": parent,
                "url": request.url(&format!("git/commits/{parent}")),
                "html_url": format!("https://github.com/{}/commit/{parent}", request.repository),
            })
        })
        .collect();
    json!({
        "sha": id,
        "node_id": "C",
        "url": request.url(&format!("git/commits/{id}")),
        "html_url": format!("https://github.com/{}/commit/{id}", request.repository),
        "tree": {
            "sha": commit.tree,
            "url": request.url(&format!("git/trees/{}", commit.tree)),
        },
        // GitHub gives a message back without its last line break.
        "message": commit.message.trim_end(),
        "parents": parents,
    })
}

fn blob_json(request: &Request<'_>, id: &str, content: &[u8]) -> Value {
    let mut wrapped = String::new();
    for line in STANDARD.encode(content).as_bytes().chunks(60) {
        wrapped.extend(line.iter().map(|b| char::from(*b)));
        wrapped.push('\n');
    }
    json!({
        "sha": id,
        "node_id": "B",
        "size": content.len(),
        "url": request.url(&format!("git/blobs/{id}")),
        "content": wrapped,
        "encoding": "base64",
    })
}
