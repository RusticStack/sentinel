//! A first pipeline for a repository that has none, chosen by the files in its root directory. Each is meant to pass as it
//! is on an ordinary project of its kind, and to be edited afterwards.

/// One way to begin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Starter {
    /// Stable name for a request.
    pub id: &'static str,
    /// For a person, such as `Node.js (pnpm)`.
    pub title: &'static str,
    /// The file that suggests it; `None` for the one that fits everything.
    pub because: Option<String>,
    /// Whether its jobs need a worker that lets them use the network.
    pub network: bool,
    pub text: String,
}

struct Kind {
    id: &'static str,
    title: &'static str,
    /// Any of these in the root directory; `*.ext` matches by extension.
    files: &'static [&'static str],
    image: &'static str,
    env: &'static [(&'static str, &'static str)],
    /// Name, class, key and path of each cache.
    cache: &'static [(&'static str, &'static str, &'static str, &'static str)],
    steps: &'static [(&'static str, &'static str)],
}

/// Most particular first: a lock file says more than the manifest beside it.
const KINDS: &[Kind] = &[
    Kind {
        id: "rust",
        title: "Rust",
        files: &["Cargo.toml"],
        image: "rust:1",
        env: &[
            ("RUSTUP_HOME", "/cache/rustup"),
            ("CARGO_HOME", "/cache/cargo"),
            ("CARGO_TARGET_DIR", "/cache/target"),
        ],
        cache: &[
            (
                "toolchain",
                "downloads",
                "toolchain-${{ hash_files('**/Cargo.toml', 'rust-toolchain.toml', 'rust-toolchain') }}",
                "/cache/rustup",
            ),
            (
                "crates",
                "downloads",
                "crates-${{ hash_files('**/Cargo.toml', '**/Cargo.lock') }}",
                "/cache/cargo",
            ),
            (
                "target",
                "compiler",
                "target-${{ hash_files('**/Cargo.toml', '**/Cargo.lock') }}",
                "/cache/target",
            ),
        ],
        steps: &[
            // The image has neither clippy nor rustfmt, and its own toolchain cannot be added to.
            (
                "toolchain",
                "rustup set profile minimal\n\
                 [ -e rust-toolchain.toml ] || [ -e rust-toolchain ] || rustup default stable\n\
                 rustup toolchain install --no-self-update\n\
                 rustup component add clippy rustfmt",
            ),
            ("clippy", "cargo clippy --workspace --all-targets"),
            ("test", "cargo test --workspace"),
        ],
    },
    Kind {
        id: "go",
        title: "Go",
        files: &["go.mod"],
        image: "golang:1",
        env: &[
            ("GOMODCACHE", "/cache/modules"),
            ("GOCACHE", "/cache/build"),
            ("GOFLAGS", "-buildvcs=false"),
        ],
        cache: &[
            (
                "modules",
                "downloads",
                "modules-${{ hash_files('go.mod', 'go.sum') }}",
                "/cache/modules",
            ),
            (
                "build",
                "compiler",
                "build-${{ hash_files('go.mod', 'go.sum') }}",
                "/cache/build",
            ),
        ],
        steps: &[("vet", "go vet ./..."), ("test", "go test ./...")],
    },
    Kind {
        id: "pnpm",
        title: "Node.js (pnpm)",
        files: &["pnpm-lock.yaml"],
        image: "node:lts",
        env: &[
            ("npm_config_cache", "/cache/npm"),
            ("COREPACK_HOME", "/tmp/corepack"),
            ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0"),
            ("pnpm_config_store_dir", "/cache/pnpm"),
            // pnpm 10 and older read only this one.
            ("npm_config_store_dir", "/cache/pnpm"),
        ],
        cache: &[
            (
                "npm",
                "downloads",
                "npm-${{ hash_files('pnpm-lock.yaml') }}",
                "/cache/npm",
            ),
            (
                "pnpm",
                "downloads",
                "pnpm-${{ hash_files('pnpm-lock.yaml') }}",
                "/cache/pnpm",
            ),
        ],
        steps: &[
            (
                "install",
                "npx --yes corepack@latest pnpm install --frozen-lockfile",
            ),
            (
                "build",
                "npx --yes corepack@latest pnpm run --if-present build",
            ),
            (
                "test",
                "npx --yes corepack@latest pnpm run --if-present test",
            ),
        ],
    },
    Kind {
        id: "bun",
        title: "Bun",
        files: &["bun.lock", "bun.lockb"],
        image: "oven/bun:1",
        env: &[("BUN_INSTALL_CACHE_DIR", "/cache/bun")],
        cache: &[(
            "bun",
            "downloads",
            "bun-${{ hash_files('package.json', 'bun.lock') }}",
            "/cache/bun",
        )],
        steps: &[
            ("install", "bun install --frozen-lockfile"),
            ("build", "bun run --if-present build"),
            ("test", "bun run --if-present test"),
        ],
    },
    Kind {
        id: "yarn",
        title: "Node.js (Yarn)",
        files: &["yarn.lock"],
        image: "node:lts",
        env: &[
            ("npm_config_cache", "/cache/npm"),
            ("COREPACK_HOME", "/tmp/corepack"),
            ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0"),
        ],
        cache: &[(
            "npm",
            "downloads",
            "npm-${{ hash_files('yarn.lock') }}",
            "/cache/npm",
        )],
        steps: &[
            ("install", "npx --yes corepack@latest yarn install"),
            ("test", "npx --yes corepack@latest yarn run test"),
        ],
    },
    Kind {
        id: "npm",
        title: "Node.js (npm)",
        files: &["package-lock.json"],
        image: "node:lts",
        env: &[("npm_config_cache", "/cache/npm")],
        cache: &[(
            "npm",
            "downloads",
            "npm-${{ hash_files('package-lock.json') }}",
            "/cache/npm",
        )],
        steps: &[
            ("install", "npm ci"),
            ("build", "npm run --if-present build"),
            ("test", "npm run --if-present test"),
        ],
    },
    Kind {
        id: "node",
        title: "Node.js",
        files: &["package.json"],
        image: "node:lts",
        env: &[("npm_config_cache", "/cache/npm")],
        cache: &[(
            "npm",
            "downloads",
            "npm-${{ hash_files('package.json') }}",
            "/cache/npm",
        )],
        steps: &[
            ("install", "npm install --no-package-lock"),
            ("build", "npm run --if-present build"),
            ("test", "npm run --if-present test"),
        ],
    },
    Kind {
        id: "uv",
        title: "Python (uv)",
        files: &["uv.lock"],
        image: "ghcr.io/astral-sh/uv:python3.14-trixie",
        env: &[
            ("UV_CACHE_DIR", "/cache/uv"),
            ("UV_PROJECT_ENVIRONMENT", "/tmp/venv"),
            ("UV_LINK_MODE", "copy"),
        ],
        cache: &[(
            "uv",
            "downloads",
            "uv-${{ hash_files('uv.lock') }}",
            "/cache/uv",
        )],
        steps: &[
            ("install", "uv sync --frozen"),
            ("test", "uv run --with pytest pytest"),
        ],
    },
    Kind {
        id: "python",
        title: "Python",
        files: &["requirements.txt"],
        image: "python:3",
        env: &[
            ("PIP_CACHE_DIR", "/cache/pip"),
            ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
        ],
        cache: &[(
            "pip",
            "downloads",
            "pip-${{ hash_files('requirements.txt') }}",
            "/cache/pip",
        )],
        steps: &[
            (
                "install",
                "python -m venv /tmp/venv && /tmp/venv/bin/pip install pytest -r requirements.txt",
            ),
            ("test", "/tmp/venv/bin/python -m pytest"),
        ],
    },
    Kind {
        id: "python-project",
        title: "Python",
        files: &["pyproject.toml", "setup.py"],
        image: "python:3",
        env: &[
            ("PIP_CACHE_DIR", "/cache/pip"),
            ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
        ],
        cache: &[(
            "pip",
            "downloads",
            "pip-${{ hash_files('pyproject.toml', 'setup.py') }}",
            "/cache/pip",
        )],
        steps: &[
            (
                "install",
                "python -m venv /tmp/venv && /tmp/venv/bin/pip install pytest -e .",
            ),
            ("test", "/tmp/venv/bin/python -m pytest"),
        ],
    },
    Kind {
        id: "gradle",
        title: "Java (Gradle)",
        files: &["gradlew"],
        image: "gradle:jdk21",
        env: &[("GRADLE_USER_HOME", "/cache/gradle")],
        cache: &[(
            "gradle",
            "downloads",
            "gradle-${{ hash_files('**/*.gradle', '**/*.gradle.kts', 'gradle/wrapper/gradle-wrapper.properties') }}",
            "/cache/gradle",
        )],
        steps: &[("build", "sh ./gradlew --no-daemon build")],
    },
    Kind {
        id: "maven",
        title: "Java (Maven)",
        files: &["pom.xml"],
        image: "maven:3-eclipse-temurin-21",
        env: &[("MAVEN_OPTS", "-Dmaven.repo.local=/cache/maven")],
        cache: &[(
            "maven",
            "downloads",
            "maven-${{ hash_files('**/pom.xml') }}",
            "/cache/maven",
        )],
        steps: &[("verify", "mvn --batch-mode verify")],
    },
    Kind {
        id: "dotnet",
        title: ".NET",
        files: &["*.sln", "*.slnx", "*.csproj", "*.fsproj"],
        image: "mcr.microsoft.com/dotnet/sdk:10.0",
        env: &[
            ("DOTNET_CLI_HOME", "/tmp"),
            ("DOTNET_CLI_TELEMETRY_OPTOUT", "1"),
            ("NUGET_PACKAGES", "/cache/nuget"),
        ],
        cache: &[(
            "nuget",
            "downloads",
            "nuget-${{ hash_files('**/*.csproj', '**/*.fsproj') }}",
            "/cache/nuget",
        )],
        steps: &[("test", "dotnet test")],
    },
];

const ANY: Kind = Kind {
    id: "any",
    title: "Any project",
    files: &[],
    image: "debian:stable-slim",
    env: &[],
    cache: &[],
    steps: &[(
        "hello",
        "ls && echo 'Put the commands that build and test your project here.'",
    )],
};

/// When the starting pipeline runs.
#[derive(Clone, Copy, Debug)]
pub enum Runs<'a> {
    /// Pushes to this branch and pull requests into it.
    Around(&'a str),
    /// Every push: a Git server without pull requests of its own to report.
    EveryPush,
}

/// The pipelines that fit a repository, the best first; the last one fits any.
pub fn starters(root: &[String], runs: Runs<'_>) -> Vec<Starter> {
    let suggests = |pattern: &&str| {
        root.iter()
            .find(|name| match pattern.strip_prefix('*') {
                Some(end) => name.ends_with(end),
                None => name == pattern,
            })
            .cloned()
    };
    let mut found: Vec<Starter> = Vec::new();
    let mut told: Vec<&str> = Vec::new();
    for kind in KINDS {
        let Some(because) = kind.files.iter().find_map(suggests) else {
            continue;
        };
        // One proposal per language: the first, which its lock file chose.
        let language = kind.title.split(' ').next().unwrap_or(kind.title);
        let language = if language == "Bun" {
            "Node.js"
        } else {
            language
        };
        if told.contains(&language) {
            continue;
        }
        told.push(language);
        found.push(starter(kind, Some(because), runs));
    }
    found.push(starter(&ANY, None, runs));
    found
}

fn starter(kind: &Kind, because: Option<String>, runs: Runs<'_>) -> Starter {
    // Only the pipeline that fetches nothing runs on a worker without a network.
    let network = !kind.cache.is_empty();
    Starter {
        id: kind.id,
        title: kind.title,
        because,
        network,
        text: text(kind, network, runs),
    }
}

/// Laid out as Prettier does it: a repository may check the format of every file it has.
fn text(kind: &Kind, network: bool, runs: Runs<'_>) -> String {
    let mut out = String::from("schema: 1\n");
    match runs {
        Runs::Around(branch) if plain(branch) => {
            out.push_str(&format!(
                "on:\n  push: {{ branches: [\"{branch}\"] }}\n  pull_request: {{ branches: [\"{branch}\"] }}\n"
            ));
        }
        Runs::Around(_) => out.push_str("on: [push, pull_request]\n"),
        Runs::EveryPush => out.push_str("on: [push]\n"),
    }
    out.push_str("jobs:\n");
    out.push_str(if kind.steps.iter().any(|(id, _)| *id == "test") {
        "  test:\n"
    } else {
        "  build:\n"
    });
    out.push_str(&format!("    image: {}\n", kind.image));
    if network {
        out.push_str(
            "    runs_on: { labels: [egress] } # a worker whose jobs may use the network\n",
        );
    }
    out.push_str("    env:\n      HOME: /tmp\n");
    for (name, value) in kind.env {
        out.push_str(&format!("      {name}: \"{value}\"\n"));
    }
    if !kind.cache.is_empty() {
        out.push_str("    cache:\n");
        for (name, class, key, path) in kind.cache {
            out.push_str(&format!(
                "      - name: {name}\n        class: {class}\n        key: \"{key}\"\n        paths: [{path}]\n"
            ));
        }
    }
    out.push_str("    steps:\n");
    for (id, run) in kind.steps {
        let run = match run.contains('\n') {
            true => format!("|\n          {}", run.replace('\n', "\n          ")),
            false => (*run).to_owned(),
        };
        out.push_str(&format!("      - id: {id}\n        run: {run}\n"));
    }
    out
}

/// A branch name that is a pattern for itself alone and needs no escape in YAML.
fn plain(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 200
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Event, compile_str};

    fn root(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn every_starter_compiles_and_runs_when_it_says() {
        for kind in KINDS.iter().chain([&ANY]) {
            let network = !kind.cache.is_empty();
            let around = compile_str(&text(kind, network, Runs::Around("release/2.x")))
                .unwrap_or_else(|error| panic!("{}: {error}", kind.id));
            assert!(
                around.on.admits(&Event::push("refs/heads/release/2.x")),
                "{}",
                kind.id
            );
            assert!(
                !around.on.admits(&Event::push("refs/heads/topic")),
                "{}",
                kind.id
            );
            assert!(
                around
                    .on
                    .admits(&Event::pull_request("refs/heads/release/2.x"))
            );
            assert_eq!(around.jobs.len(), 1);
            assert_eq!(
                around.jobs[0].spec.runs_on.labels,
                if network {
                    vec!["egress".to_owned()]
                } else {
                    vec![]
                }
            );

            let every = compile_str(&text(kind, network, Runs::EveryPush)).unwrap();
            assert!(every.on.admits(&Event::push("refs/heads/topic")));
            let odd = compile_str(&text(kind, network, Runs::Around("a\"]b*"))).unwrap();
            assert!(odd.on.admits(&Event::pull_request("refs/heads/a")));
        }
    }

    #[test]
    fn a_step_of_several_lines_stays_one_command_per_line() {
        let rust = &starters(&root(&["Cargo.toml"]), Runs::EveryPush)[0];
        let compiled = compile_str(&rust.text).unwrap();
        let run = &compiled.jobs[0].spec.steps[0].run;
        assert_eq!(run.lines().count(), 4, "{run}");
        assert!(run.lines().all(|line| !line.starts_with(' ')), "{run}");
    }

    #[test]
    fn a_lock_file_decides_and_each_language_is_offered_once() {
        let offered = |names: &[&str]| -> Vec<&str> {
            starters(&root(names), Runs::EveryPush)
                .iter()
                .map(|starter| starter.id)
                .collect()
        };
        assert_eq!(
            offered(&["package.json", "pnpm-lock.yaml"]),
            ["pnpm", "any"]
        );
        assert_eq!(offered(&["package.json", "bun.lock"]), ["bun", "any"]);
        assert_eq!(offered(&["package.json"]), ["node", "any"]);
        assert_eq!(offered(&["pyproject.toml", "uv.lock"]), ["uv", "any"]);
        assert_eq!(
            offered(&["Cargo.toml", "package.json", "package-lock.json"]),
            ["rust", "npm", "any"]
        );
        assert_eq!(offered(&["App.sln", "README.md"]), ["dotnet", "any"]);
        assert_eq!(offered(&["README.md"]), ["any"]);
        let found = starters(&root(&["App.sln"]), Runs::EveryPush);
        assert_eq!(found[0].because.as_deref(), Some("App.sln"));
        assert!(found[0].network && !found[1].network);
    }
}
