//! The one route that takes secrets without a sign-in. The token is the one of the documentation's example ("OpenID Connect",
//! docs.github.com, Actions), signed with a key of the test, and the workflow is run with the real bash and curl.

use std::{collections::HashMap, process::Command, sync::Arc};

use sentinel_auth::sealed::Key;
use sentinel_core::{
    RepoId, RunnerPermissions, TenantId, UnixMillis, WritePermissions,
    auth::{Namespace, Permissions, Principal, Role},
};
use sentinel_github::fake::{FakeGithub, actions::Signer};
use sentinel_link::{controller::Controller, identity::Identity};
use sentinel_store::{
    Durability, Store,
    auth::{self, NamespaceKind},
    forge_repos::{self, Seen},
    local_auth, registration, secrets,
    sources_forge::{self, Snapshot},
    tokens::{self, Grant},
};
use serde_json::{Value, json};
use yaml_rust2::{Yaml, YamlLoader};

const DELIVERY: &str = "/api/v1/hooks/actions-secrets";
const IMPORTS: &str = "/api/v1/tenants/acme/secrets/actions-imports";
const WIDGET: &str = "/api/v1/tenants/acme/secrets/actions-imports?repo=widget";
const PUBLIC: &str = "https://ci.example.com";
/// The commit that has the workflow, as in the documentation's example.
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
/// In no answer, log line or database file, whatever happens to it.
const CANARY: &str = "canary-9d41f07c2b6e";

struct World {
    dir: tempfile::TempDir,
    github: FakeGithub,
    signer: Signer,
    store: Arc<Store>,
    key: Arc<Key>,
    _controller: Controller,
    server: Option<sentinel_api::Server>,
    base: String,
    token: String,
    widget: RepoId,
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
    }
}

/// Two organizations with a repository each, 74 and 75 at GitHub, and one of no forge.
fn world(public_url: Option<&str>) -> World {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(dir.path().join("metadata.sqlite"), Durability::Normal).unwrap());
    let logs = Arc::new(sentinel_store::logs::LogStore::open(dir.path().join("logs")).unwrap());
    let objects = Arc::new(sentinel_store::objects::Objects::open(dir.path()).unwrap());
    let path = dir.path().join("master.key");
    Key::create(&path).unwrap();
    let key = Arc::new(Key::load(&path).unwrap());
    let now = UnixMillis::now();
    let password = b"correct horse battery staple";
    let root = local_auth::bootstrap(&store, "root", "Root", password, now).unwrap();
    let widget = store
        .writer()
        .write(move |tx| {
            let whole = Principal::new(root, Permissions::ALL, None, None);
            let mut first = None;
            for (slug, external_id, account_id, id) in [("acme", 42, 65, 74), ("other", 43, 66, 75)]
            {
                let tenant = TenantId::new();
                let name = Namespace::parse(slug).unwrap();
                auth::create_namespace(tx, whole, tenant, name, NamespaceKind::Organization, now)?;
                auth::set_membership(tx, whole, tenant, root, Role::TenantAdmin)?;
                let installation = sources_forge::refresh(
                    tx,
                    Snapshot {
                        app: sentinel_store::github_app::stand_in(tx)?,
                        external_id,
                        account_id,
                        login: slug,
                        personal: false,
                        suspended: false,
                        permissions_valid: true,
                        runner: RunnerPermissions::NONE,
                        write: WritePermissions::NONE,
                        expected: 0,
                    },
                    now,
                )?;
                registration::bind_installation_trusted(tx, installation, tenant, now)?;
                let seen = Seen {
                    id,
                    name: "widget".into(),
                    remote: format!("https://github.com/{slug}/widget.git"),
                    default_branch: Some("main".into()),
                    archived: false,
                };
                let added = forge_repos::add(
                    tx,
                    sentinel_store::auth::Authority::credential(whole),
                    tenant,
                    installation,
                    &[seen],
                    now,
                )?;
                first.get_or_insert(added[0].repo);
                auth::create_repo(tx, whole, tenant, RepoId::new(), "plain", now)?;
            }
            Ok(first.unwrap())
        })
        .unwrap();
    let granted = tokens::provision(
        &store,
        Grant {
            user: root,
            name: "test",
            permissions: Permissions::ALL,
            tenant: None,
            repo: None,
            lifetime_ms: 600_000,
        },
        now,
    )
    .unwrap();
    let controller = Controller::start(
        Arc::clone(&store),
        Arc::clone(&logs),
        Arc::clone(&objects),
        Identity::generate("controller").unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let github = FakeGithub::start("client-secret");
    let signer = Signer::new("one");
    github.replay("/.well-known/jwks", &signer.keys().to_string());
    let server = sentinel_api::Server::start_with(
        sentinel_api::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            store: Arc::clone(&store),
            logs,
            objects,
            controller: controller.handle(),
            secret_key: Some(Arc::clone(&key)),
            sessions: local_auth::Policy::default(),
            intake: None,
            public_url: public_url.map(str::to_owned),
            trusted_proxies: sentinel_api::TrustedProxy::loopback(),
        },
        sentinel_api::Options {
            actions_issuer: Some(github.base()),
            ..sentinel_api::Options::default()
        },
    )
    .unwrap();
    World {
        base: format!("http://{}", server.local_addr()),
        dir,
        github,
        signer,
        store,
        key,
        _controller: controller,
        server: Some(server),
        token: format!("Bearer {}", sentinel_auth::token::format(&granted.secret)),
        widget,
    }
}

impl World {
    fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String) {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build(),
        );
        let mut request = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = agent.run(request.body(body).unwrap()).unwrap();
        let status = response.status().as_u16();
        (status, response.into_body().read_to_string().unwrap())
    }

    fn ask(&self, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let body = match method {
            "POST" | "PUT" => body.to_string(),
            _ => String::new(),
        };
        let headers = [("authorization", self.token.as_str())];
        let (status, text) = self.send(method, path, &headers, body.as_bytes());
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// An open import whose commit is known, for A and API_TOKEN if `body` has no names.
    fn open(&self, body: &Value) -> Value {
        let mut body = body.clone();
        if body["names"].is_null() {
            body["names"] = json!(["A", "API_TOKEN"]);
        }
        let (status, import) = self.ask("POST", WIDGET, &body);
        assert_eq!(status, 201, "{import}");
        assert_eq!(import["commit"], Value::Null);
        let (status, import) = self.ask("PUT", &commit(&import), &json!({"sha": COMMIT}));
        assert_eq!(status, 200, "{import}");
        assert_eq!(import["commit"], COMMIT);
        import
    }

    /// The claims of the run that answers `import`.
    fn claims(&self, import: &Value) -> Value {
        let text = import["workflow"]["text"].as_str().unwrap();
        let (_, rest) = text.split_once("&audience=").unwrap();
        let (audience, _) = rest.split_once('"').unwrap();
        let branch = format!("refs/heads/{}", import["branch"].as_str().unwrap());
        self.signer
            .claims(&self.github.base(), audience, &branch, UnixMillis::now())
    }

    fn bring(&self, token: &str, body: &[u8]) -> (u16, String) {
        let proof = format!("Bearer {token}");
        self.send("POST", DELIVERY, &[("authorization", &proof)], body)
    }

    fn secrets(&self) -> Vec<(String, String, i64)> {
        self.store
            .read(|c| {
                let mut found = c.prepare(
                    "SELECT t.slug, s.name, s.current_version FROM secrets s JOIN tenants t ON t.id = s.tenant_id
                     ORDER BY 1, 2",
                )?;
                let rows = found.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .unwrap()
    }
}

fn commit(import: &Value) -> String {
    format!(
        "{IMPORTS}/{}/commit?repo=widget",
        import["id"].as_str().unwrap()
    )
}

/// What the workflow sends.
fn body(pairs: &[(&str, &str)]) -> Vec<u8> {
    let pairs = pairs
        .iter()
        .map(|(name, value)| format!("{name}\0{value}\0"));
    pairs.collect::<String>().into_bytes()
}

#[test]
fn a_run_brings_the_secrets_once_and_no_answer_has_a_value() {
    let w = world(Some(PUBLIC));
    let import = w.open(&json!({"names": ["API_TOKEN", "EMPTY"]}));
    assert_eq!(import["state"], "open");
    let token = w.signer.sign(&w.claims(&import));
    let body = body(&[("API_TOKEN", CANARY), ("EMPTY", ""), ("OTHER", CANARY)]);
    let (status, answer) = w.bring(&token, &body);
    assert_eq!((status, answer.as_str()), (200, r#"{"ok":true}"#));

    let path = format!("{IMPORTS}/{}?repo=widget", import["id"].as_str().unwrap());
    let (status, read) = w.ask("GET", &path, &Value::Null);
    assert_eq!(status, 200, "{read}");
    assert_eq!(read["state"], "delivered");
    assert!(read.get("workflow").is_none(), "{read}");
    assert_eq!(read["delivered"]["run"], "9001");
    assert_eq!(read["delivered"]["attempt"], 2);
    let told: Vec<(&str, &str)> = read["delivered"]["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["name"].as_str().unwrap(),
                row["result"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(told, [("API_TOKEN", "stored"), ("EMPTY", "bad_value")]);

    let (_, list) = w.ask(
        "GET",
        "/api/v1/tenants/acme/secrets?repo=widget",
        &Value::Null,
    );
    assert_eq!(list["secrets"][0]["name"], "API_TOKEN");
    assert_eq!(list["secrets"][0]["actions_run"], "9001");
    let (_, audit) = w.ask("GET", "/api/v1/tenants/acme/audit", &Value::Null);
    let event = &audit["events"][0];
    assert_eq!(event["action"], "deliver_import");
    assert_eq!(event["via"], "actions_run");
    assert_eq!(event["target"], import["id"]);
    assert_eq!(
        event["details"],
        json!({"repository": "widget", "run": "9001", "names": ["API_TOKEN"]})
    );
    assert_eq!(audit["events"][1]["action"], "open_import");
    for text in [
        answer,
        read.to_string(),
        list.to_string(),
        audit.to_string(),
    ] {
        assert!(!text.contains(CANARY), "{text}");
    }
    for name in ["metadata.sqlite", "metadata.sqlite-wal"] {
        let bytes = std::fs::read(w.dir.path().join(name)).unwrap();
        let found = bytes.windows(CANARY.len()).any(|b| b == CANARY.as_bytes());
        assert!(!found, "a value in {name}");
    }

    let again = w.bring(&token, &body);
    assert_eq!(again.0, 401, "{}", again.1);
    assert_eq!(w.secrets(), [("acme".into(), "API_TOKEN".into(), 1)]);
}

/// A stranger learns from no refusal what there is: each is the same to the last byte, and none stores anything.
#[test]
fn every_refusal_is_the_same() {
    let w = world(Some(PUBLIC));
    let import = w.open(&json!({}));
    let good = w.claims(&import);
    let with = |changes: Value| {
        let mut claims = good.clone();
        for (name, value) in changes.as_object().unwrap() {
            claims[name] = value.clone();
        }
        w.signer.sign(&claims)
    };
    let now = UnixMillis::now().0 / 1000;
    let signed = w.signer.sign(&good);
    let (text, signature) = signed.rsplit_once('.').unwrap();
    let (header, payload) = text.split_once('.').unwrap();
    let base64 = |value: Value| {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
    };
    let none = base64(json!({"typ": "JWT", "alg": "none", "kid": "one"}));
    let symmetric = base64(json!({"typ": "JWT", "alg": "HS256", "kid": "one"}));
    let mut changed = good.clone();
    changed["run_id"] = json!("9002");
    let changed = base64(changed);
    let tokens = [
        (
            "another audience",
            with(json!({"aud": "https://github.com/octo-org"})),
        ),
        ("another repository", with(json!({"repository_id": "75"}))),
        (
            "one Sentinel has never heard of",
            with(json!({"repository_id": "1"})),
        ),
        ("another owner", with(json!({"repository_owner_id": "66"}))),
        (
            "another event",
            with(json!({"event_name": "pull_request_target"})),
        ),
        ("another branch", with(json!({"ref": "refs/heads/main"}))),
        (
            "another commit on the branch",
            with(json!({"sha": "8".repeat(40), "workflow_sha": "8".repeat(40)})),
        ),
        (
            "a workflow of another commit",
            with(json!({"workflow_sha": "8".repeat(40)})),
        ),
        (
            "another issuer",
            with(json!({"iss": "https://token.example.com"})),
        ),
        ("expired", with(json!({"exp": now - 61}))),
        ("not yet", with(json!({"nbf": now + 120}))),
        (
            "another signature",
            format!("{header}.{changed}.{signature}"),
        ),
        ("another key", Signer::new("one").sign(&good)),
        ("none", format!("{none}.{payload}.")),
        (
            "none with a signature",
            format!("{none}.{payload}.{signature}"),
        ),
        ("HS256", format!("{symmetric}.{payload}.{signature}")),
        ("no token", "sentinel".into()),
        (
            "too long",
            format!("{text}{}.{signature}", "A".repeat(8 * 1024)),
        ),
    ];
    let body = body(&[("API_TOKEN", CANARY)]);
    let missing = w.send("POST", DELIVERY, &[], &body);
    assert_eq!(missing.0, 401, "{}", missing.1);
    for (n, (what, token)) in tokens.iter().enumerate() {
        // From an address each, as the limit of one is not what is asked here.
        let (proof, address) = (format!("Bearer {token}"), format!("192.0.2.{n}"));
        let headers = [
            ("authorization", proof.as_str()),
            ("x-forwarded-for", &address),
        ];
        assert_eq!(w.send("POST", DELIVERY, &headers, &body), missing, "{what}");
    }
    assert!(w.secrets().is_empty());

    // An import that is over answers like one that never was.
    let path = format!("{IMPORTS}/{}?repo=widget", import["id"].as_str().unwrap());
    assert_eq!(w.ask("DELETE", &path, &Value::Null).1["state"], "ended");
    assert_eq!(w.bring(&signed, &body), missing);

    // The positive control: the same claims are taken as long as an import waits for them.
    let import = w.open(&json!({}));
    let token = w.signer.sign(&w.claims(&import));
    assert_eq!(w.bring(&token, &body).0, 200);
}

/// GitHub may have begun to sign with a key that nobody has read yet, so this is not the last word, and curl tries again.
#[test]
fn a_key_that_may_not_be_looked_up_yet_is_worth_another_try() {
    let w = world(Some(PUBLIC));
    let claims = w.claims(&w.open(&json!({})));
    let strange = Signer::new("two").sign(&claims);
    assert_eq!(w.bring(&strange, b"").0, 401, "looked up for it");
    let (status, answer) = w.bring(&strange, b"");
    assert_eq!(status, 429, "{answer}");
}

#[test]
fn a_body_that_does_not_fit_leaves_the_import_open() {
    let w = world(Some(PUBLIC));
    let import = w.open(&json!({}));
    let token = w.signer.sign(&w.claims(&import));
    for body in [
        String::new(),
        "\0".into(),
        "A\0".into(),
        format!("A\0{CANARY}"),
        format!("A\0{CANARY}\0B\0"),
        "\0value\0".into(),
        "A\0one value\0A\0another\0".into(),
        "A B\0value\0".into(),
        format!("{}\0value\0", "A".repeat(65)),
        (0..201).map(|n| format!("S{n}\0value\0")).collect(),
    ] {
        let (status, answer) = w.bring(&token, body.as_bytes());
        assert_eq!(status, 400, "{answer}");
        assert!(!answer.contains(CANARY), "{answer}");
    }
    // Refused by its length, before a byte of it is read.
    let proof = format!("Authorization: Bearer {token}\r\n");
    let (status, answer) = announced(&w, &proof, (10 << 20) + 1);
    assert_eq!(status, 413, "{answer}");
    // And with a token that is refused, the length is not even looked at.
    let (status, answer) = announced(&w, "Authorization: Bearer no\r\n", (10 << 20) + 1);
    assert_eq!(status, 401, "{answer}");
    assert!(w.secrets().is_empty());
    assert_eq!(w.bring(&token, &body(&[("A", "value")])).0, 200);
}

/// What a request with a body of `length` bytes, none of which are sent, is answered.
fn announced(w: &World, proof: &str, length: usize) -> (u16, String) {
    use std::io::{Read, Write};
    let address = w.base.trim_start_matches("http://");
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let head = format!(
        "POST {DELIVERY} HTTP/1.1\r\nHost: {address}\r\n{proof}Content-Length: {length}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).unwrap();
    let mut answer = Vec::new();
    // The answer comes without the body, and then the connection ends.
    let _ = stream.read_to_end(&mut answer);
    let answer = String::from_utf8_lossy_owned(answer);
    let status = answer.split(' ').nth(1).expect("a status").parse().unwrap();
    (status, answer)
}

#[test]
fn a_client_that_keeps_trying_has_to_wait_and_the_others_do_not() {
    let w = world(Some(PUBLIC));
    let from = |address: &str| {
        let headers = [("authorization", "Bearer no"), ("x-forwarded-for", address)];
        w.send("POST", DELIVERY, &headers, b"{}").0
    };
    let answers: Vec<u16> = (0..12).map(|_| from("192.0.2.1")).collect();
    assert_eq!(answers[..10], [401; 10]);
    assert!(answers[10..].contains(&429), "{answers:?}");
    assert_eq!(from("192.0.2.2"), 401);
}

#[test]
fn what_cannot_work_is_said_before_anything_is_opened() {
    let refused = |w: &World, path: &str, body: &Value| {
        let (_, list) = w.ask("GET", path, &Value::Null);
        let (status, answer) = w.ask("POST", path, body);
        let reason = answer["details"]["reason"].as_str().map(str::to_owned);
        (
            list["refused"]["reason"].as_str().map(str::to_owned),
            status,
            reason,
        )
    };
    let both = |why: &str| (Some(why.to_owned()), 409, Some(why.to_owned()));
    let own = json!({"names": ["A"], "runner": "self-hosted"});
    let hosted = json!({"names": ["A"]});

    let w = world(None);
    assert_eq!(refused(&w, WIDGET, &own), both("no_public_url"));
    let plain = format!("{IMPORTS}?repo=plain");
    assert_eq!(
        refused(&w, &plain, &hosted).0.as_deref(),
        Some("not_connected")
    );
    let w = world(Some("http://ci.example.com"));
    assert_eq!(refused(&w, WIDGET, &own).2.as_deref(), Some("not_https"));
    // GitHub's machines do not reach it, but a runner of the repository's own may.
    let w = world(Some("https://10.0.0.5"));
    assert_eq!(refused(&w, WIDGET, &hosted), both("private_address"));
    assert_eq!(w.ask("POST", WIDGET, &own).0, 201);
    let w = world(Some(PUBLIC));
    assert_eq!(refused(&w, &plain, &hosted), both("not_connected"));
    let (_, list) = w.ask("GET", WIDGET, &Value::Null);
    assert_eq!(
        (&list["github_id"], &list["refused"]),
        (&json!(74), &Value::Null)
    );
}

fn steps(text: &str) -> Yaml {
    let mut read = YamlLoader::load_from_str(text).expect("YAML");
    assert_eq!(read.len(), 1, "{text}");
    read.remove(0)
}

/// Runs both steps of the workflow as a runner does: each value is in the environment of its step, and one that GitHub does
/// not have is empty there.
fn run(w: &World, import: &Value, values: &HashMap<&str, &str>) -> Vec<std::process::Output> {
    let text = import["workflow"]["text"].as_str().unwrap();
    let workflow = steps(text);
    let job = &workflow["jobs"]["import"];
    let token = w.signer.sign(&w.claims(import));
    let (_, rest) = text.split_once("&audience=").unwrap();
    let (audience, _) = rest.split_once('"').unwrap();
    // The answer's form is the one in "OpenID Connect reference", docs.github.com.
    w.github.replay(
        &format!("/idtoken?api-version=2.0&audience={audience}"),
        &json!({"count": 1400, "value": token}).to_string(),
    );
    let temp = tempfile::tempdir().unwrap();
    let mut done = Vec::new();
    for step in job["steps"].as_vec().unwrap() {
        // curl here trusts no certificate of ours, so what the workflow calls is this server by its loopback address.
        let script = step["run"].as_str().unwrap().replace(PUBLIC, &w.base);
        let mut command = Command::new("bash");
        command
            .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", &script])
            .env("RUNNER_TEMP", temp.path())
            .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
            .env(
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                format!("{}/idtoken?api-version=2.0", w.github.base()),
            );
        if let Some(env) = step["env"].as_hash() {
            for (name, value) in env {
                let value = value.as_str().unwrap();
                // In any other form GitHub's runner may not know the value when it prints the variables of the step.
                let secret = value
                    .strip_circumfix("${{ secrets.", " }}")
                    .unwrap_or_else(|| panic!("{value}"));
                let given = values.get(secret).copied().unwrap_or_default();
                command.env(name.as_str().unwrap(), given);
            }
        }
        done.push(command.output().expect("bash"));
    }
    let left = std::fs::read_dir(temp.path()).unwrap().count();
    assert_eq!(left, 0, "the token is still on the runner's disk");
    done
}

#[test]
fn the_workflow_brings_what_was_asked_for_and_prints_nothing_of_it() {
    let w = world(Some(PUBLIC));
    // What a shell, printf or JSON could spoil.
    let hard = "two\nlines \"quoted\" \\n $HOME `id` %s é 'x'\n\n";
    let values = HashMap::from([("API_TOKEN", CANARY), ("HARD", hard), ("LEFT", "not asked")]);
    let import = w.open(&json!({"names": ["API_TOKEN", "HARD", "GONE"]}));
    let out = run(&w, &import, &values);
    for out in &out {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{text}");
        assert_eq!(text, "");
    }
    let (repo, key) = (w.widget, Arc::clone(&w.key));
    let given = w
        .store
        .writer()
        .write(move |tx| {
            let now = UnixMillis::now();
            secrets::registry_auth(tx, &key, repo, "any", "HARD", now)
        })
        .unwrap();
    let secrets::Login::Given(given) = given else {
        panic!("the job gets no value");
    };
    assert_eq!(given[..], *hard.as_bytes());
    let names: Vec<String> = w.secrets().into_iter().map(|(_, name, _)| name).collect();
    assert_eq!(names, ["API_TOKEN", "HARD"]);
}

#[test]
fn a_workflow_that_is_refused_says_so_and_nothing_else() {
    let w = world(Some(PUBLIC));
    let import = w.open(&json!({"names": ["API_TOKEN"]}));
    let path = format!("{IMPORTS}/{}?repo=widget", import["id"].as_str().unwrap());
    w.ask("DELETE", &path, &Value::Null);
    let out = run(&w, &import, &HashMap::from([("API_TOKEN", CANARY)]));
    assert!(out[0].status.success());
    assert!(!out[1].status.success());
    assert_eq!(
        String::from_utf8_lossy(&out[1].stdout),
        "::error title=Sentinel::Sentinel did not take the secrets (HTTP 401, curl 0).\n"
    );
}

#[test]
fn the_workflow_starts_for_its_branch_only_and_may_do_nothing_else() {
    let w = world(Some(PUBLIC));
    let import = w.open(&json!({
        "names": ["A"],
        "environment": "prod: \"x\" # y",
        "runner": "my, [runner]",
    }));
    let text = import["workflow"]["text"].as_str().unwrap();
    let workflow = steps(text);
    let branches = workflow["on"]["push"]["branches"].as_vec().unwrap();
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].as_str(), import["branch"].as_str());
    assert_eq!(workflow["on"].as_hash().unwrap().len(), 1);
    assert_eq!(workflow["permissions"].as_hash().unwrap().len(), 1);
    assert_eq!(workflow["permissions"]["id-token"].as_str(), Some("write"));
    let job = &workflow["jobs"]["import"];
    assert_eq!(job["environment"]["name"].as_str(), Some("prod: \"x\" # y"));
    assert_eq!(job["environment"]["deployment"].as_bool(), Some(false));
    assert_eq!(job["runs-on"].as_str(), Some("my, [runner]"));
    assert!(!text.contains("uses:"), "{text}");
    for injected in ["${{ github.token }}", "a\nb", ""] {
        let body = json!({"names": ["A"], "runner": injected});
        let (status, _) = w.ask("POST", WIDGET, &body);
        assert_eq!(status, 400, "{injected:?}");
    }
}
