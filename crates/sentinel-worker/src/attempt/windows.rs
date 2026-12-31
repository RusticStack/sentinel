//! How the steps of a Windows job get what a Linux step reads from files of exports: as variables of the step itself. No
//! runtime writes them down there, they go to the machine's agent and into the environment of the one process.

use sentinel_pipeline::run::StepCommand;
use sentinel_protocol::secrets::{DeliveryBundle, TargetKind};

use crate::{Error, Result, job_token::JobToken};

type Variables = Vec<(String, Option<String>)>;

/// Where a Windows machine has what the worker calls `path`.
pub(super) fn place(path: &str) -> String {
    format!("C:{}", path.replace('/', "\\"))
}

/// The secrets of `step` and the job's token.
pub(super) fn secrets(
    bundle: &DeliveryBundle,
    step: usize,
    token: Option<&JobToken>,
    command: &StepCommand,
) -> Result<Variables> {
    let mut out = Variables::new();
    for target in &bundle.targets {
        let mine = target.step as usize == step;
        if !mine && target.target != TargetKind::Token {
            continue;
        }
        let value = bundle
            .values
            .get(target.value as usize)
            .ok_or_else(|| Error::Preparation("secret target index".into()))?
            .expose();
        let value = std::str::from_utf8(value)
            .ok()
            .filter(|value| !value.contains('\0'))
            .ok_or_else(|| Error::Preparation(format!("secret {} is not text", target.name)))?;
        match &target.target {
            TargetKind::Environment => out.push((target.name.clone(), Some(value.to_owned()))),
            TargetKind::Token => {
                let token = token.ok_or_else(|| Error::Preparation("job token".into()))?;
                let set = command.env.iter().rev();
                let count = set
                    .filter(|(name, _)| name.eq_ignore_ascii_case("GIT_CONFIG_COUNT"))
                    .find_map(|(_, count)| count.parse().ok())
                    .unwrap_or(0);
                let given = token.variables(value, count).into_iter();
                out.extend(given.map(|(name, value)| (name, Some(value))));
            }
            TargetKind::File { .. } | TargetKind::RegistryAuth => {
                return Err(Error::Preparation(
                    "a Windows job gets its secrets as variables only".into(),
                ));
            }
        }
    }
    Ok(out)
}

/// The worker's variables with `given` over them and over the step's own; one without a value is not set at all.
pub(super) fn variables(
    command: &mut StepCommand,
    extra: &[(String, String)],
    given: Variables,
) -> Vec<(String, String)> {
    let mut extra = extra.to_vec();
    for (name, value) in given {
        let other = |(known, _): &(String, String)| !known.eq_ignore_ascii_case(&name);
        command.env.retain(other);
        extra.retain(other);
        if let Some(value) = value {
            extra.push((name, value));
        }
    }
    extra
}

#[cfg(test)]
mod tests {
    use sentinel_protocol::secrets::{DeliveryTarget, DeliveryValue};

    use super::*;

    fn command() -> StepCommand {
        StepCommand {
            argv: Vec::new(),
            script: None,
            env: vec![
                ("Path_Of".into(), "job".into()),
                ("Gone".into(), "job".into()),
                ("KEPT".into(), "job".into()),
            ],
            values: Vec::new(),
            secrets: Vec::new(),
            secret_files: Vec::new(),
            workdir: None,
            timeout_secs: 1,
        }
    }

    #[test]
    fn what_the_run_decides_wins_whatever_the_case_of_a_name() {
        let mut command = command();
        let extra = [("CI".to_owned(), "true".to_owned())];
        let given = vec![
            ("PATH_OF".to_owned(), Some("run".to_owned())),
            ("GONE".to_owned(), None),
        ];
        let extra = variables(&mut command, &extra, given);
        assert_eq!(command.env, [("KEPT".to_owned(), "job".to_owned())]);
        let shown: Vec<_> = extra.iter().map(|(n, v)| (&**n, &**v)).collect();
        assert_eq!(shown, [("CI", "true"), ("PATH_OF", "run")]);
        assert_eq!(place("/run/x/y"), r"C:\run\x\y");
    }

    #[test]
    fn a_step_gets_its_own_secrets_and_none_that_is_no_text() {
        let target = |step, value, target| DeliveryTarget {
            step,
            value,
            name: format!("S{value}"),
            target,
        };
        let mut bundle = DeliveryBundle {
            values: [&b"one"[..], b"two", b"\xff"]
                .map(|bytes| DeliveryValue::new(bytes.to_vec()))
                .into(),
            targets: vec![
                target(0, 0, TargetKind::Environment),
                target(1, 1, TargetKind::Environment),
                target(2, 2, TargetKind::Environment),
            ],
        };
        let of = |bundle: &DeliveryBundle, step| secrets(bundle, step, None, &command());
        assert_eq!(
            of(&bundle, 1).unwrap(),
            [("S1".to_owned(), Some("two".to_owned()))]
        );
        let why = of(&bundle, 2).unwrap_err().to_string();
        assert!(why.contains("S2 is not text"), "{why}");
        bundle.targets = vec![target(0, 0, TargetKind::File { path: "x".into() })];
        assert!(of(&bundle, 0).is_err());
    }
}
