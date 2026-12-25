//! What says a job publishes or deploys. Moving such a job changes where credentials are used and
//! from where a release goes out, so it moves only when someone names it. These are signals, not
//! proof: a false one costs a person one more choice, a missed one is a job moved like any other.

use std::fmt;

use super::Uses;
use crate::yaml::Node;

/// The token permissions a release or a deployment is made with.
const SCOPES: &[&str] = &[
    "all",
    "attestations",
    "contents",
    "deployments",
    "id-token",
    "packages",
    "pages",
];
const EVENTS: &[&str] = &["deployment", "release"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivers {
    Environment(String),
    Permission(String),
    Event(String),
    Action(String),
    /// A step, counted from one, runs such a command. The command is not kept: it may hold a token.
    Command {
        step: usize,
    },
    Name,
}

impl fmt::Display for Delivers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Environment(name) => write!(f, "it deploys to the environment `{name}`"),
            Self::Permission(scope) => write!(f, "its token may write `{scope}`"),
            Self::Event(event) => write!(f, "it runs on the `{event}` event"),
            Self::Action(action) => write!(f, "it uses `{action}`"),
            Self::Command { step } => {
                write!(f, "step {step} runs a command that publishes or deploys")
            }
            Self::Name => f.write_str("its name says so"),
        }
    }
}

/// Everything but the commands its steps run.
pub(super) fn of_job(id: &str, node: &Node, events: &[String], uses: &Uses) -> Vec<Delivers> {
    let mut out = Vec::new();
    if let Some(environment) = &uses.environment {
        out.push(Delivers::Environment(environment.clone()));
    }
    for (scope, access) in &uses.permissions {
        if access == "write" && SCOPES.contains(&scope.as_str()) {
            out.push(Delivers::Permission(scope.clone()));
        }
    }
    for event in events {
        if EVENTS.contains(&event.as_str()) {
            out.push(Delivers::Event(event.clone()));
        }
    }
    for action in uses.actions.iter().chain(&uses.workflow) {
        if names_delivery(action.split('@').next().unwrap_or_default()) {
            out.push(Delivers::Action(action.clone()));
        }
    }
    let name = match node.get("name") {
        Some(Node::Str(name)) => name.as_str(),
        _ => "",
    };
    if names_delivery(id) || names_delivery(name) {
        out.push(Delivers::Name);
    }
    out
}

fn names_delivery(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| {
            let word = word.to_ascii_lowercase();
            word == "push"
                || ["publish", "deploy", "release"]
                    .iter()
                    .any(|w| word.contains(w))
        })
}

/// The words of each command of a script, from the program on.
fn commands(script: &str) -> impl Iterator<Item = impl Iterator<Item = &str> + Clone> {
    script
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .flat_map(|line| line.split([';', '|', '&', '(', ')', '`']))
        .map(|command| {
            command
                .split_whitespace()
                .map(|word| word.trim_matches(['"', '\'']))
                .skip_while(|word| {
                    word.contains('=')
                        || matches!(*word, "!" | "do" | "else" | "exec" | "if" | "sudo" | "then")
                })
        })
}

pub(super) fn runs_docker(script: &str) -> bool {
    commands(script).any(|mut words| matches!(words.next(), Some("docker" | "docker-compose")))
}

pub(super) fn runs_delivery(script: &str) -> bool {
    commands(script).any(|words| {
        if matches!(
            words.clone().next(),
            None | Some("cat" | "cd" | "echo" | "grep" | "ls" | "mkdir" | "printf" | "test")
        ) {
            return false;
        }
        words.clone().any(|word| word == "--push")
            || words.take(4).any(|word| {
                // Cargo's own output directory is `target/release`.
                !word.starts_with('-')
                    && !word.contains("target/")
                    && (matches!(word, "apply" | "upload")
                        || names_delivery(word.rsplit('/').next().unwrap_or(word)))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_that_releases_or_deploys_is_noticed_and_an_ordinary_build_is_not() {
        for script in [
            "npm publish",
            "npm ci && pnpm -r publish --access public",
            "NODE_AUTH_TOKEN=x npm publish",
            "sudo docker push registry/app:1",
            "docker buildx build --platform linux/amd64,linux/arm64 -t a --push .",
            "gh release create v1",
            "terraform apply -auto-approve",
            "python -m twine upload dist/*",
            "./scripts/deploy.sh production",
            "if ok; then\n  kubectl apply -f app.yml\nfi",
        ] {
            assert!(runs_delivery(script), "{script}");
        }
        for script in [
            "cargo build --release",
            "cp target/release/app dist/",
            "echo \"release notes\"",
            "# npm publish",
            "pushd web",
            "npm ci\nnpm test",
            "mkdir -p release",
        ] {
            assert!(!runs_delivery(script), "{script}");
        }
    }

    #[test]
    fn a_docker_command_is_one_whose_program_is_docker() {
        assert!(runs_docker("set -e\nsudo docker build ."));
        assert!(runs_docker("cd app && docker-compose up -d"));
        assert!(!runs_docker("# docker build ."));
        assert!(!runs_docker("cat docs/docker compose"));
    }
}
