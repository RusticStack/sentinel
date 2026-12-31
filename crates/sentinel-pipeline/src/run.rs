use std::{borrow::Cow, fmt};

use serde::{Deserialize, Serialize};

use crate::input::InputValue;

use crate::{
    compile::CompiledPipeline,
    expr::{Context, EvalError, Template},
    schema::{Job, Os, Shell, Step},
};

/// `ref_name` is provenance only; fetches use the pinned `sha`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedSource {
    pub repo: String,
    pub sha: String,
    pub ref_name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceError {
    EmptyRepo,
    InvalidSha,
}

impl PinnedSource {
    pub fn new(repo: &str, sha: &str, ref_name: Option<&str>) -> Result<Self, SourceError> {
        if repo.is_empty() || repo.len() > 512 {
            return Err(SourceError::EmptyRepo);
        }
        let valid = (sha.len() == 40 || sha.len() == 64)
            && sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !valid {
            return Err(SourceError::InvalidSha);
        }
        Ok(Self {
            repo: repo.to_owned(),
            sha: sha.to_owned(),
            ref_name: ref_name.map(str::to_owned),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRef {
    pub name: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    Empty,
    InvalidDigest,
    InvalidTag,
    InvalidName,
}

impl ImageRef {
    pub fn parse(reference: &str) -> Result<Self, ImageError> {
        if reference.is_empty() {
            return Err(ImageError::Empty);
        }
        let (rest, digest) = match reference.split_once('@') {
            Some((r, d)) => {
                let hex = d.strip_prefix("sha256:").ok_or(ImageError::InvalidDigest)?;
                if hex.len() != 64
                    || !hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(ImageError::InvalidDigest);
                }
                (r, Some(d.to_owned()))
            }
            None => (reference, None),
        };
        let last_slash = rest.rfind('/').map_or(0, |i| i + 1);
        let (name, tag) = match rest[last_slash..].find(':') {
            Some(i) => {
                let tag = &rest[last_slash + i + 1..];
                if tag.is_empty()
                    || tag.len() > 128
                    || !tag
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
                {
                    return Err(ImageError::InvalidTag);
                }
                (&rest[..last_slash + i], Some(tag.to_owned()))
            }
            None => (rest, None),
        };
        if name.is_empty() || name.ends_with('/') || name.starts_with('/') {
            return Err(ImageError::InvalidName);
        }
        Ok(Self {
            name: name.to_owned(),
            tag,
            digest,
        })
    }

    /// The repository with its registry, as a registry client needs it: `rust` is `docker.io/library/rust`.
    pub fn repository(&self) -> Cow<'_, str> {
        match self.name.split_once('/') {
            None => Cow::Owned(format!("docker.io/library/{}", self.name)),
            Some(("docker.io", image)) if !image.contains('/') => {
                Cow::Owned(format!("docker.io/library/{image}"))
            }
            Some((host, _)) if host == "localhost" || host.contains(['.', ':']) => {
                Cow::Borrowed(&self.name)
            }
            Some(_) => Cow::Owned(format!("docker.io/{}", self.name)),
        }
    }

    pub fn is_pinned(&self) -> bool {
        self.digest.is_some()
    }

    pub fn pin(&mut self, digest: &str) -> Result<(), ImageError> {
        if self.digest.is_some() {
            return Err(ImageError::InvalidDigest);
        }
        let parsed = ImageRef::parse(&format!("{}@{digest}", self.name))?;
        self.digest = parsed.digest;
        Ok(())
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if let Some(t) = &self.tag {
            write!(f, ":{t}")?;
        }
        if let Some(d) = &self.digest {
            write!(f, "@{d}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSpec {
    pub source: PinnedSource,
    pub pipeline: CompiledPipeline,
    /// The values this run was given, ascending by name: the declarations' defaults plus whatever a
    /// manual dispatch supplied. They are not part of the digest or of any check identity.
    pub inputs: Vec<(String, InputValue)>,
    /// Each job's image, in job order.
    pub images: Vec<ImageRef>,
    /// The images of each job's services, in the order it declares them.
    pub services: Vec<Vec<ImageRef>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecError {
    Image { job: usize, error: ImageError },
    Encode,
    Decode,
}

/// The leading byte of an encoded [`RunSpec`]. A reader refuses every other value, so a worker never runs a spec it
/// would misread.
pub const SPEC_FORMAT: u8 = 1;

impl RunSpec {
    pub fn new(source: PinnedSource, pipeline: CompiledPipeline) -> Result<Self, SpecError> {
        let mut images = Vec::with_capacity(pipeline.jobs.len());
        let mut services = Vec::with_capacity(pipeline.jobs.len());
        for (i, job) in pipeline.jobs.iter().enumerate() {
            let parse = |image: &str| {
                ImageRef::parse(image).map_err(|error| SpecError::Image { job: i, error })
            };
            images.push(parse(&job.spec.image)?);
            services.push(
                job.spec
                    .services
                    .iter()
                    .map(|service| parse(&service.image))
                    .collect::<Result<_, _>>()?,
            );
        }
        Ok(Self {
            source,
            pipeline,
            inputs: Vec::new(),
            images,
            services,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, SpecError> {
        postcard::to_extend(self, vec![SPEC_FORMAT]).map_err(|_| SpecError::Encode)
    }

    /// Makes the spec readable for a worker of before there were Windows jobs, if `job` is one it can run: it does not know
    /// their shells. Answers whether anything changed.
    pub fn without_windows_shells(&mut self, job: usize) -> bool {
        let windows = |job: &crate::compile::CompiledJob| job.spec.runs_on.os == Some(Os::Windows);
        if self.pipeline.jobs.get(job).is_none_or(windows) {
            return false;
        }
        let mut changed = false;
        for job in self.pipeline.jobs.iter_mut().filter(|job| windows(job)) {
            job.spec
                .steps
                .iter_mut()
                .for_each(|step| step.shell = Shell::Sh);
            if let Some(finalize) = &mut job.spec.finalize {
                finalize.shell = Shell::Sh;
            }
            changed = true;
        }
        changed
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SpecError> {
        let Some((&SPEC_FORMAT, body)) = bytes.split_first() else {
            return Err(SpecError::Decode);
        };
        match postcard::take_from_bytes(body) {
            Ok((spec, [])) => Ok(spec),
            _ => Err(SpecError::Decode),
        }
    }

    pub fn step_command(&self, job: usize, step: usize) -> Option<StepCommand> {
        let j = &self.pipeline.jobs.get(job)?.spec;
        let s = j.steps.get(step)?;
        Some(StepCommand::new(j, s))
    }

    /// The command a job's finalizer runs, bounded by its own timeout and by nothing a step declares.
    pub fn finalize_command(&self, job: usize) -> Option<StepCommand> {
        let j = &self.pipeline.jobs.get(job)?.spec;
        let f = j.finalize.as_ref()?;
        Some(StepCommand::finalize(j, f))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepCommand {
    pub argv: Vec<String>,
    /// For a Windows shell, which reads its commands from a file: its name in [`SCRIPT_DIR`] and what is in it.
    pub script: Option<(&'static str, String)>,
    /// Worker SENTINEL_* variables come after these so a pipeline cannot spoof them.
    pub env: Vec<(String, String)>,
    /// Variables the run decides. They are text from strangers, so they reach the command in a file it sources, never
    /// in an argument or in what a runtime writes down.
    pub values: Vec<(String, Template)>,
    pub secrets: Vec<String>,
    pub secret_files: Vec<crate::schema::SecretFile>,
    pub workdir: Option<String>,
    pub timeout_secs: u64,
}

/// Where a Windows machine has the script of the step that runs, without its drive.
pub const SCRIPT_DIR: &str = "/run/sentinel-step";

/// PowerShell 7 ends a script at a program that failed, and leaves 1 for its exit code: the step gets the program's own.
const PWSH: &str = "$PSNativeCommandUseErrorActionPreference = $true
trap { if ($_.Exception -isnot [Management.Automation.NativeCommandExitException]) { break }; \
[Console]::Error.WriteLine(\"$_`n$($_.InvocationInfo.PositionMessage)\"); exit $_.Exception.ExitCode }
";

/// What runs `script` with a job's `shell`, and the file it reads if it needs one.
///
/// PowerShell goes on after a program that failed, unless one from 7.4 on is told not to. It ends with the exit code of the
/// last one, so that in Windows PowerShell at least a script that ends in a failure is one.
fn shell_command(
    windows: bool,
    shell: Shell,
    script: &str,
) -> (Vec<String>, Option<(&'static str, String)>) {
    const POWERSHELL: [&str; 5] = [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
    ];
    let (program, preference) = match shell {
        Shell::Powershell => ("powershell", ""),
        Shell::Pwsh => ("pwsh", PWSH),
        Shell::Bash if windows => {
            let mut argv = shell_argv(shell);
            argv.pop();
            argv.push(format!("C:{SCRIPT_DIR}/step.sh"));
            return (argv, Some(("step.sh", script.to_owned())));
        }
        Shell::Sh | Shell::Bash => {
            let mut argv = shell_argv(shell);
            argv.push(script.to_owned());
            return (argv, None);
        }
    };
    let mut argv = vec![program.to_owned()];
    argv.extend(POWERSHELL.map(str::to_owned));
    argv.extend(["-File".to_owned(), format!("C:{SCRIPT_DIR}/step.ps1")]);
    // Windows PowerShell takes a file for the system's old code page unless a mark says otherwise.
    let text = format!(
        "\u{feff}$ErrorActionPreference = 'Stop'\n{preference}{script}\nif (Test-Path -LiteralPath variable:\\LASTEXITCODE) {{ exit $LASTEXITCODE }}\n"
    );
    (argv, Some(("step.ps1", text)))
}

fn shell_argv(shell: Shell) -> Vec<String> {
    match shell {
        // Taken by `shell_command`.
        Shell::Powershell | Shell::Pwsh => Vec::new(),
        Shell::Sh => vec!["/bin/sh".to_owned(), "-e".to_owned(), "-c".to_owned()],
        Shell::Bash => vec![
            "bash".to_owned(),
            "-e".to_owned(),
            "-o".to_owned(),
            "pipefail".to_owned(),
            "-c".to_owned(),
        ],
    }
}

/// The bytes one variable's rendered value may have.
pub const MAX_VARIABLE_BYTES: usize = 4096;

/// A variable whose value could not be told for this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariableError {
    pub name: String,
    pub error: EvalError,
}

impl fmt::Display for VariableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "env.{}: {}", self.name, self.error)
    }
}

/// The environment a command runs with: the job's variables, each replaced by the command's own of that name.
fn merged_env(job: &[(String, Template)], own: &[(String, Template)]) -> Vec<(String, Template)> {
    let mut env = job.to_vec();
    for (k, v) in own {
        match env.iter_mut().find(|(name, _)| name == k) {
            Some(slot) => slot.1 = v.clone(),
            None => env.push((k.clone(), v.clone())),
        }
    }
    env
}

/// The variables of one step as its commands see them in this run; `None` is a variable that is not set.
pub(crate) fn step_env(
    job: &Job,
    step: &Step,
    ctx: &dyn Context,
) -> Result<Vec<(String, Option<String>)>, VariableError> {
    render_variables(&merged_env(&job.env, &step.env), ctx)
}

pub fn render_variables(
    variables: &[(String, Template)],
    ctx: &dyn Context,
) -> Result<Vec<(String, Option<String>)>, VariableError> {
    variables
        .iter()
        .map(
            |(name, value)| match value.render_variable(ctx, MAX_VARIABLE_BYTES) {
                Ok(value) => Ok((name.clone(), value)),
                Err(error) => Err(VariableError {
                    name: name.clone(),
                    error,
                }),
            },
        )
        .collect()
}

type Variables<T> = Vec<(String, T)>;

/// The variables whose text the pipeline states, and those whose value the run decides.
fn split_env(env: Variables<Template>) -> (Variables<String>, Variables<Template>) {
    let mut stated = Vec::with_capacity(env.len());
    let mut values = Vec::new();
    for (name, value) in env {
        match value.literal() {
            Some(text) => stated.push((name, text.to_owned())),
            None => values.push((name, value)),
        }
    }
    (stated, values)
}

impl StepCommand {
    /// The finalizer's command: the job's environment and workdir, no secrets, no output file.
    fn finalize(job: &Job, finalize: &crate::schema::Finalize) -> Self {
        let windows = job.runs_on.os == Some(Os::Windows);
        let (argv, script) = shell_command(windows, finalize.shell, &finalize.run);
        let (env, values) = split_env(merged_env(&job.env, &finalize.env));
        let workdir = match (&job.workdir, &finalize.workdir) {
            (None, None) => None,
            (Some(j), None) => Some(j.clone()),
            (None, Some(f)) => Some(f.clone()),
            (Some(j), Some(f)) => Some(format!("{j}/{f}")),
        };
        Self {
            argv,
            script,
            env,
            values,
            secrets: Vec::new(),
            secret_files: Vec::new(),
            workdir,
            timeout_secs: finalize.timeout_secs,
        }
    }

    fn new(job: &Job, step: &Step) -> Self {
        let windows = job.runs_on.os == Some(Os::Windows);
        let (argv, script) = shell_command(windows, step.shell, &step.run);
        let (env, values) = split_env(merged_env(&job.env, &step.env));
        // Both workdirs are validated as normalised relative paths, so joining cannot escape.
        let workdir = match (&job.workdir, &step.workdir) {
            (None, None) => None,
            (Some(j), None) => Some(j.clone()),
            (None, Some(s)) => Some(s.clone()),
            (Some(j), Some(s)) => Some(format!("{j}/{s}")),
        };
        Self {
            argv,
            script,
            env,
            values,
            secrets: step.secrets.clone(),
            secret_files: step.secret_files.clone(),
            workdir,
            timeout_secs: step.timeout_secs.unwrap_or(job.timeout_secs),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_protocol::cache::Class;

    use crate::{
        compile_str,
        schema::{ArtifactWhen, History},
    };

    const SHA: &str = "0c87e0181c794fe2bbfeb15dc34e7b6aae375d8b";

    fn full_spec() -> RunSpec {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/pipelines/valid/full.yml"
        ))
        .unwrap();
        RunSpec::new(
            PinnedSource::new("repo", SHA, None).unwrap(),
            compile_str(&text).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_windows_shell_reads_its_script_from_a_file() {
        let text = "schema: 1\non: [push]\njobs:\n  a:\n    runs_on: {os: windows}\n    steps:\n      - {id: p, run: \"echo \\\"é\\\"\"}\n      - {id: c, run: b, shell: powershell}\n      - {id: b, run: c, shell: bash}\n";
        let spec = RunSpec::new(
            PinnedSource::new("repo", SHA, None).unwrap(),
            compile_str(text).unwrap(),
        )
        .unwrap();
        let step = |index| spec.step_command(0, index).unwrap();
        let (own, old, bash) = (step(0), step(1), step(2));
        assert_eq!(own.argv[0], "pwsh");
        assert_eq!(own.argv[6..], ["-File", "C:/run/sentinel-step/step.ps1"]);
        let (name, script) = own.script.unwrap();
        assert_eq!(name, "step.ps1");
        assert!(script.starts_with(&format!(
            "\u{feff}$ErrorActionPreference = 'Stop'\n{PWSH}echo \"é\"\n"
        )));
        assert!(script.ends_with("{ exit $LASTEXITCODE }\n"));
        assert_eq!(old.argv[0], "powershell");
        assert!(
            old.script
                .unwrap()
                .1
                .starts_with("\u{feff}$ErrorActionPreference = 'Stop'\nb\n")
        );
        assert_eq!(
            bash.argv,
            [
                "bash",
                "-e",
                "-o",
                "pipefail",
                "C:/run/sentinel-step/step.sh"
            ]
        );
        assert_eq!(bash.script.unwrap(), ("step.sh", "c".to_owned()));
        let linux = full_spec().step_command(0, 0).unwrap();
        assert_eq!(linux.script, None);
    }

    #[test]
    fn a_job_beside_a_windows_job_goes_to_a_worker_that_knows_none() {
        let text = "schema: 1\non: [push]\njobs:\n  l:\n    image: busybox\n    steps: [{id: s, run: a}]\n  w:\n    runs_on: {os: windows}\n    finalize: {run: b}\n    steps: [{id: s, run: c}]\n";
        let mut spec = RunSpec::new(
            PinnedSource::new("repo", SHA, None).unwrap(),
            compile_str(text).unwrap(),
        )
        .unwrap();
        let before = spec.clone();
        let at = |name: &str| {
            spec.pipeline
                .jobs
                .iter()
                .position(|j| j.name == name)
                .unwrap()
        };
        let (linux, windows) = (at("l"), at("w"));
        assert!(!spec.without_windows_shells(windows));
        assert_eq!(spec, before);
        assert!(spec.without_windows_shells(linux));
        let job = &spec.pipeline.jobs[windows].spec;
        let finalize = job.finalize.as_ref().unwrap();
        assert_eq!((job.steps[0].shell, finalize.shell), (Shell::Sh, Shell::Sh));
        assert_eq!(spec.pipeline.jobs[linux], before.pipeline.jobs[linux]);
        assert!(!full_spec().without_windows_shells(0));
    }

    #[test]
    fn sources_require_a_full_hex_sha() {
        assert!(PinnedSource::new("git@x:y.git", SHA, Some("main")).is_ok());
        assert_eq!(
            PinnedSource::new("", SHA, None),
            Err(SourceError::EmptyRepo)
        );
        assert_eq!(
            PinnedSource::new("r", "main", None),
            Err(SourceError::InvalidSha)
        );
        assert_eq!(
            PinnedSource::new("r", &SHA.to_uppercase(), None),
            Err(SourceError::InvalidSha)
        );
    }

    #[test]
    fn image_references_parse_and_pin_once() {
        let r = ImageRef::parse("rust:1-bookworm").unwrap();
        assert_eq!(
            (r.name.as_str(), r.tag.as_deref(), r.digest.as_deref()),
            ("rust", Some("1-bookworm"), None)
        );
        let r = ImageRef::parse("localhost:5000/org/img").unwrap();
        assert_eq!(
            (r.name.as_str(), r.tag.as_deref()),
            ("localhost:5000/org/img", None)
        );
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut r = ImageRef::parse(&format!("ghcr.io/o/i:v1@{digest}")).unwrap();
        assert!(r.is_pinned());
        assert_eq!(r.to_string(), format!("ghcr.io/o/i:v1@{digest}"));
        assert_eq!(
            r.pin(&digest),
            Err(ImageError::InvalidDigest),
            "already pinned"
        );
        let mut t = ImageRef::parse("busybox").unwrap();
        assert!(!t.is_pinned());
        t.pin(&digest).unwrap();
        assert_eq!(t.to_string(), format!("busybox@{digest}"));
        assert_eq!(ImageRef::parse("img@md5:x"), Err(ImageError::InvalidDigest));
        assert_eq!(ImageRef::parse("img:"), Err(ImageError::InvalidTag));
        assert_eq!(ImageRef::parse("/img"), Err(ImageError::InvalidName));
    }

    #[test]
    fn run_spec_round_trips_and_derives_commands() {
        let spec = full_spec();
        let bytes = spec.encode().unwrap();
        assert_eq!(bytes[0], SPEC_FORMAT);
        assert_eq!(RunSpec::decode(&bytes).unwrap(), spec);
        for bad_format in [0u8, SPEC_FORMAT + 1, 255] {
            assert_eq!(
                RunSpec::decode(&[&[bad_format], &bytes[1..]].concat()),
                Err(SpecError::Decode),
                "format {bad_format}"
            );
        }
        assert_eq!(
            RunSpec::decode(&bytes[..bytes.len() - 1]),
            Err(SpecError::Decode)
        );
        assert_eq!(RunSpec::decode(&[]), Err(SpecError::Decode));
        assert_eq!(
            RunSpec::decode(&bytes[..bytes.len() / 2]),
            Err(SpecError::Decode)
        );

        let fmt = spec.step_command(0, 0).unwrap();
        assert_eq!(
            fmt.argv,
            ["/bin/sh", "-e", "-c", "cargo fmt --all -- --check"]
        );
        assert_eq!(fmt.timeout_secs, 300);
        assert_eq!(fmt.workdir, None);
        let test = spec.step_command(0, 1).unwrap();
        assert_eq!(test.argv[..5], ["bash", "-e", "-o", "pipefail", "-c"]);
        assert_eq!(test.workdir.as_deref(), Some("crates/app"));
        assert_eq!(test.timeout_secs, 1200, "falls back to the job timeout");
        assert_eq!(test.env.len(), 2);
        assert!(spec.step_command(0, 9).is_none());
        assert!(!spec.images[0].is_pinned());
    }

    #[test]
    fn a_blob_with_trailing_bytes_is_not_a_spec() {
        let blob = full_spec().encode().unwrap();
        for tail in [&[0xAAu8][..], &[0], &blob[1..]] {
            let longer = [blob.as_slice(), tail].concat();
            assert_eq!(RunSpec::decode(&longer), Err(SpecError::Decode));
        }
    }

    #[test]
    fn every_optional_declaration_survives_the_round_trip() {
        let text = "schema: 1
on: [push, schedule]
jobs:
  a:
    image: busybox
    runs_on: {labels: [kvm], isolation: microvm}
    secrets: [TOKEN, REGISTRY]
    registry_auth: REGISTRY
    cache:
      - {name: dl, class: downloads, key: k, paths: [/root/.cargo/registry]}
    checkout:
      history: full
      repositories:
        - {repo: shared, path: vendor/shared, ref: refs/heads/main, history: {depth: 25}}
    steps:
      - {id: first, run: echo hi, outputs: [version], secrets: [TOKEN], secret_files: {TOKEN: config/token}}
    outputs: [version]
    artifacts:
      - {name: early, paths: [out], when: 'step:first'}
      - {name: dist, paths: [out], class: debug}
  b:
    image: busybox
    needs: [a]
    steps: [{id: one, run: echo hi}]
    handoff: [{from: a, artifact: dist, into: incoming}]
    finalize: {run: echo done, timeout: 30s}
";
        let spec = RunSpec::new(
            PinnedSource::new("r", SHA, None).unwrap(),
            compile_str(text).unwrap(),
        )
        .unwrap();
        let bytes = spec.encode().unwrap();
        let decoded = RunSpec::decode(&bytes).unwrap();
        assert_eq!(decoded, spec);

        assert!(decoded.pipeline.on.schedule);
        let a = &decoded.pipeline.jobs[0].spec;
        assert_eq!(a.runs_on.isolation, Some(crate::schema::Isolation::Microvm));
        assert_eq!(a.registry_auth.as_deref(), Some("REGISTRY"));
        assert_eq!(a.cache[0].class, Class::Downloads);
        assert_eq!(a.history, History::Full);
        assert_eq!(a.checkouts[0].history, History::Depth(25));
        assert_eq!(a.outputs, ["version"]);
        assert_eq!(a.steps[0].secret_files.len(), 1);
        assert_eq!(a.artifacts[0].when, ArtifactWhen::Step(0));
        assert_eq!(a.artifacts[1].class.as_deref(), Some("debug"));
        assert_eq!(
            decoded.pipeline.jobs[1].spec.handoff[0].into.as_deref(),
            Some("incoming")
        );

        let finalizer = decoded.finalize_command(1).unwrap();
        assert_eq!(finalizer.argv[0], "/bin/sh");
        assert_eq!(finalizer.timeout_secs, 30);
        assert!(finalizer.secrets.is_empty());
        assert!(decoded.finalize_command(0).is_none());
    }

    #[test]
    fn a_variable_the_run_decides_is_kept_apart_and_replaced_by_name() {
        let text = "schema: 1
on: [push]
jobs:
  a:
    image: busybox
    env: {A: '${{ event.head_ref }}', B: job, C: '${{ event.tag }}'}
    steps:
      - {id: s, run: echo, env: {A: step, B: 'v-${{ event.sha }}'}}
    finalize: {run: echo, env: {C: done}}
";
        let spec = RunSpec::new(
            PinnedSource::new("r", SHA, None).unwrap(),
            compile_str(text).unwrap(),
        )
        .unwrap();
        let names = |list: &[(String, Template)]| {
            list.iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
        };
        let step = spec.step_command(0, 0).unwrap();
        assert_eq!(step.env, [("A".to_owned(), "step".to_owned())]);
        assert_eq!(
            names(&step.values),
            ["B=v-${{ event.sha }}", "C=${{ event.tag }}"]
        );
        let finalizer = spec.finalize_command(0).unwrap();
        assert_eq!(finalizer.env.len(), 2);
        assert_eq!(names(&finalizer.values), ["A=${{ event.head_ref }}"]);
        assert_eq!(RunSpec::decode(&spec.encode().unwrap()).unwrap(), spec);
    }

    #[test]
    fn a_handoff_goes_back_to_where_it_was_unless_a_directory_is_named() {
        let with = |into: &str| {
            compile_str(&format!(
                "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    steps: [{{id: s, run: x}}]\n    artifacts: [{{name: dist, paths: [dist]}}]\n  b:\n    image: busybox\n    needs: [a]\n    steps: [{{id: s, run: x}}]\n    handoff: [{{from: a, artifact: dist{into}}}]\n"
            ))
            .unwrap()
        };
        let (omitted, dot, named) = (with(""), with(", into: ."), with(", into: in"));
        assert_eq!(omitted.jobs[1].spec.handoff[0].into, None);
        assert_eq!(omitted.jobs[1].spec, dot.jobs[1].spec);
        assert_eq!(named.jobs[1].spec.handoff[0].into.as_deref(), Some("in"));
        let explained = |pipeline| crate::explain::Explanation::of(&pipeline).render_text();
        assert!(explained(omitted).contains("  handoff a/dist\n"));
        assert!(explained(named).contains("  handoff a/dist into in\n"));
    }

    #[test]
    fn step_env_overrides_job_env_by_name() {
        let text = "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    env: {A: job, B: job}\n    workdir: base\n    steps:\n      - id: s\n        run: echo\n        env: {B: step, C: step}\n        workdir: sub\n";
        let spec = RunSpec::new(
            PinnedSource::new("r", SHA, None).unwrap(),
            compile_str(text).unwrap(),
        )
        .unwrap();
        let c = spec.step_command(0, 0).unwrap();
        assert_eq!(
            c.env,
            vec![
                ("A".to_owned(), "job".to_owned()),
                ("B".to_owned(), "step".to_owned()),
                ("C".to_owned(), "step".to_owned())
            ]
        );
        assert_eq!(c.workdir.as_deref(), Some("base/sub"));
        assert_eq!(c.timeout_secs, 3600);
    }
}
