//! The workflow that brings the secrets. It uses no action of anybody, and nothing secret is ever an argument of a program
//! or a line of the log: a value goes from the environment of the step into curl's input.

use sentinel_store::actions_imports::Import;
use serde_json::json;

pub(super) const PATH: &str = ".github/workflows/sentinel-import.yml";
/// GitHub's own machine, when no runner is named.
const RUNNER: &str = "ubuntu-latest";

/// `url`: where the run delivers.
pub(super) fn render(import: &Import, url: &str) -> String {
    // YAML reads JSON's strings. What the workflow would evaluate in them was refused when the import was opened.
    let text = |value: &str| json!(value).to_string();
    let Import {
        branch, audience, ..
    } = import;
    let environment = import.environment.as_deref().map_or_default(|name| {
        format!(
            "    environment:\n      name: {}\n      deployment: false\n",
            text(name)
        )
    });
    let (variables, sends) = match &import.names {
        Some(names) => {
            let variables = names
                .iter()
                .enumerate()
                .map(|(n, name)| format!("          S{n}: ${{{{ toJSON(secrets.{name}) }}}}\n"))
                .collect::<String>();
            let pairs: Vec<String> = names
                .iter()
                .enumerate()
                .map(|(n, name)| {
                    format!(
                        "            printf '%s\"{name}\":%s' '{}' \"$S{n}\"\n",
                        if n == 0 { "{" } else { "," }
                    )
                })
                .collect();
            (
                variables,
                format!("{}            printf '}}'\n", pairs.concat()),
            )
        }
        None => (
            "          S: ${{ toJSON(secrets) }}\n".to_owned(),
            "            printf '%s' \"$S\"\n".to_owned(),
        ),
    };
    format!(
        r#"# Brings secrets of this repository to Sentinel, once. Sentinel made this file. Delete the branch and the run afterwards.
name: {name}
on:
  push:
    branches: [{branch}]
permissions:
  id-token: write
jobs:
  import:
    runs-on: {runner}
    timeout-minutes: 5
{environment}    steps:
      - name: Prove which run this is
        shell: bash
        run: |
          set -euo pipefail
          umask 077
          fail() {{ echo "::error title=Sentinel::$1"; exit 1; }}
          [ -n "${{ACTIONS_ID_TOKEN_REQUEST_URL:-}}" ] || fail "GitHub gives this run no token to prove itself with."
          answer=$(printf 'Authorization: bearer %s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" |
            curl -sS --fail --max-time 30 --retry 3 -H @- "$ACTIONS_ID_TOKEN_REQUEST_URL&audience={audience}") ||
            fail "GitHub did not give this run a token to prove itself with (curl $?)."
          [[ $answer =~ \"value\"[[:space:]]*:[[:space:]]*\"([A-Za-z0-9._-]+)\" ]] || fail "GitHub's answer has no token."
          printf 'Authorization: Bearer %s\n' "${{BASH_REMATCH[1]}}" > "$RUNNER_TEMP/sentinel-import"
      - name: Bring the secrets
        shell: bash
        env:
{variables}        run: |
          set -euo pipefail
          proof=$RUNNER_TEMP/sentinel-import
          trap 'rm -f "$proof"' EXIT
          secrets() {{
{sends}          }}
          code=0
          status=$(secrets | curl -sS --max-time 180 --retry 3 -o /dev/null -w '%{{http_code}}' -H @"$proof" \
            -H 'Content-Type: application/json' --data-binary @- '{url}') || code=$?
          if [ "$status" != 200 ]; then
            echo "::error title=Sentinel::Sentinel did not take the secrets (HTTP $status, curl $code)."
            exit 1
          fi
"#,
        name = text(&format!("Sentinel import {}", &branch[branch.len() - 8..])),
        runner = text(import.runner.as_deref().unwrap_or(RUNNER)),
    )
}
