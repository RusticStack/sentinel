//! What a repository's GitHub Actions workflows use, where each of their jobs can run, and the one
//! change Sentinel offers to make to them: the value of a job's `runs-on`.
//!
//! Only the keys those answers need are read. An unread key cannot stop a workflow from being
//! listed, and cannot be lost either: [`relabel`] replaces the bytes of a label and nothing else,
//! then reads the result back and compares the two documents.

use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    ops::Range,
};

use sentinel_core::runner::{Labelled, RunnerClass};

use crate::yaml::{self, MAX_PIPELINE_FILE_BYTES, Node, ValueSpan, YamlError};

mod change;
mod delivery;
mod labels;

pub use change::{Relabelled, Unproven, relabel};
pub use delivery::Delivers;
pub use labels::{ClassTarget, Declared, Destination, DockerHosts, KeepReason, classify};

/// The most label sets one `runs-on` is resolved to; past it the label counts as unresolved.
pub const MAX_VARIANTS: usize = 64;

/// What this deployment can run, which is what decides where a job may go.
#[derive(Clone, Copy, Debug)]
pub struct Deployment<'a> {
    pub docker: DockerHosts,
    /// The runner classes it serves: a label for any other would queue forever.
    pub classes: &'a [RunnerClass],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workflow {
    pub path: String,
    pub name: Option<String>,
    pub events: Vec<String>,
    pub jobs: Vec<Job>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub name: Option<String>,
    /// 1-based line of the job's key.
    pub line: usize,
    /// `runs-on` as written.
    pub runs_on: Declared,
    /// Every label set `runs-on` can become and where it leads: one, unless a matrix chooses.
    pub placements: Vec<Placement>,
    pub standing: Standing,
    /// Why the job looks like one that publishes or deploys; empty when nothing says so.
    pub delivers: Vec<Delivers>,
    pub uses: Uses,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub labels: Vec<String>,
    pub destination: Destination,
}

/// What a job runs with. Names and references only: a value or a script may hold a credential.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    pub actions: Vec<String>,
    /// The workflow a `jobs.<id>.uses` calls.
    pub workflow: Option<String>,
    pub container: Option<String>,
    pub services: Vec<String>,
    /// It needs a Docker daemon: a container, a service, a Docker action or a `docker` command.
    pub docker: bool,
    /// Secret names; `*` when every secret is passed on.
    pub secrets: Vec<String>,
    pub environment: Option<String>,
    /// The token permissions in force, the workflow's when the job states none.
    pub permissions: Vec<(String, String)>,
}

/// Whether the label change applies to a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Its label already names a Sentinel class, so it is never edited.
    Sentinel,
    Movable(Move),
    Blocked(Blocker),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    pub to: ClassTarget,
    /// The bytes of the label, or from the first label of a list to the last.
    span: Range<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocker {
    Label(KeepReason),
    /// Its matrix runs it on more than one runner, and `runs-on` is one value for all of them.
    Matrix,
    /// It calls another workflow, whose own jobs name their runners.
    Reusable,
    NotServed(RunnerClass),
    /// The label is written in a form (a folded or escaped string) this edit does not touch.
    Written,
}

impl Blocker {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Label(reason) => reason.as_str(),
            Self::Matrix => "matrix",
            Self::Reusable => "reusable",
            Self::NotServed(_) => "not_served",
            Self::Written => "written",
        }
    }
}

impl fmt::Display for Blocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Label(reason) => f.write_str(reason.note()),
            Self::Matrix => f.write_str(
                "its matrix runs it on different runners, and runs-on is one value for all of them",
            ),
            Self::Reusable => {
                f.write_str("it calls another workflow, whose own jobs name their runners")
            }
            Self::NotServed(class) => write!(f, "this deployment does not serve `{class}`"),
            Self::Written => f.write_str("its label is not written as a plain or quoted word"),
        }
    }
}

/// Why a workflow could not be read. The other workflows of the repository still are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unreadable {
    Yaml(YamlError),
    Shape { at: String, expected: &'static str },
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Yaml(error) => write!(f, "{error}"),
            Self::Shape { at, expected } => write!(f, "{at}: expected {expected}"),
        }
    }
}
impl std::error::Error for Unreadable {}

type Result<T> = std::result::Result<T, Unreadable>;

fn shape<T>(at: impl Into<String>, expected: &'static str) -> Result<T> {
    Err(Unreadable::Shape {
        at: at.into(),
        expected,
    })
}

/// A workflow as a document. A script is one scalar, so the pipeline loader's scalar limit does not
/// apply; the file's own size bounds it.
fn load(text: &str) -> std::result::Result<Node, YamlError> {
    yaml::load_within(text, MAX_PIPELINE_FILE_BYTES)
}

/// What one workflow file holds.
pub fn analyze(path: &str, text: &str, deployment: &Deployment<'_>) -> Result<Workflow> {
    let root = load(text).map_err(Unreadable::Yaml)?;
    let Some(Node::Map(jobs)) = root.get("jobs") else {
        return shape("jobs", "a mapping of jobs");
    };
    if jobs.is_empty() {
        return shape("jobs", "at least one job");
    }
    let events = match root.get("on") {
        Some(Node::Seq(events)) => events.iter().filter_map(string).collect(),
        Some(Node::Map(events)) => events.iter().map(|(event, _)| event.clone()).collect(),
        Some(event) => string(event).into_iter().collect(),
        None => Vec::new(),
    };
    let mut secrets = BTreeSet::new();
    if let Some(env) = root.get("env") {
        scan_secrets(env, &mut secrets);
    }
    let spans = yaml::spans(text).map_err(Unreadable::Yaml)?;
    let file = File {
        text,
        spans: spans
            .iter()
            .map(|span| (span.path.as_str(), span))
            .collect(),
        lines: line_starts(text),
        permissions: root.get("permissions"),
        secrets,
        events: &events,
        deployment,
    };
    let jobs = jobs
        .iter()
        .map(|(id, node)| file.job(id, node))
        .collect::<Result<Vec<Job>>>()?;
    Ok(Workflow {
        path: path.to_owned(),
        name: root.get("name").and_then(string),
        events,
        jobs,
    })
}

/// What every job of one file is read against.
struct File<'a> {
    text: &'a str,
    spans: HashMap<&'a str, &'a ValueSpan>,
    lines: Vec<usize>,
    permissions: Option<&'a Node>,
    /// The secrets the workflow's own `env` hands to every job.
    secrets: BTreeSet<&'a str>,
    events: &'a [String],
    deployment: &'a Deployment<'a>,
}

impl File<'_> {
    fn job(&self, id: &str, node: &Node) -> Result<Job> {
        let at = format!("jobs.{id}");
        if !is_name(id) {
            return shape("jobs", "job ids of letters, digits, `_` and `-`");
        }
        if !matches!(node, Node::Map(_)) {
            return shape(at, "a mapping");
        }
        let mut uses = self.uses(node);
        let runs_on = match (node.get("runs-on").map(declared), &uses.workflow) {
            (Some(Some(declared)), _) => declared,
            (None, Some(_)) => Declared::default(),
            _ => return shape(format!("{at}.runs-on"), "a label, labels or a group"),
        };
        let mut delivers = delivery::of_job(id, node, self.events, &uses);
        for (index, step) in steps(node).iter().enumerate() {
            if let Some(Node::Str(script)) = step.get("run") {
                uses.docker |= delivery::runs_docker(script);
                if delivery::runs_delivery(script) {
                    delivers.push(Delivers::Command { step: index + 1 });
                }
            }
        }
        let placements: Vec<Placement> = if uses.workflow.is_some() {
            Vec::new()
        } else {
            let matrix = node
                .get("strategy")
                .and_then(|strategy| strategy.get("matrix"));
            variants(&runs_on.labels, matrix)
                .into_iter()
                .map(|labels| {
                    let declared = Declared {
                        labels,
                        group: runs_on.group.clone(),
                    };
                    let destination = classify(&declared, uses.docker, self.deployment.docker);
                    Placement {
                        labels: declared.labels,
                        destination,
                    }
                })
                .collect()
        };
        let standing = self.standing(&at, node, &placements);
        let line = self
            .spans
            .get(at.as_str())
            .and_then(|span| span.key)
            .map_or(1, |key| line_at(&self.lines, key));
        Ok(Job {
            id: id.to_owned(),
            name: node.get("name").and_then(string),
            line,
            runs_on,
            placements,
            standing,
            delivers,
            uses,
        })
    }

    fn standing(&self, at: &str, node: &Node, placements: &[Placement]) -> Standing {
        let [first, rest @ ..] = placements else {
            return Standing::Blocked(Blocker::Reusable);
        };
        let ours = |placement: &Placement| {
            matches!(
                RunnerClass::of_labels(placement.labels.iter().map(String::as_str)),
                Labelled::Class(_)
            )
        };
        if placements.iter().all(ours) {
            return Standing::Sentinel;
        }
        if !rest.is_empty() {
            return Standing::Blocked(Blocker::Matrix);
        }
        let to = match first.destination {
            Destination::Class(to) => to,
            Destination::Keep(reason) => return Standing::Blocked(Blocker::Label(reason)),
        };
        if !self.deployment.classes.contains(&to.class) {
            return Standing::Blocked(Blocker::NotServed(to.class));
        }
        match self.label_span(at, node) {
            Some(span) => Standing::Movable(Move { to, span }),
            None => Standing::Blocked(Blocker::Written),
        }
    }

    /// The bytes from the first label of a job to its last, when each is written as the word it
    /// is: a parser's position is trusted only where the text there says the same.
    fn label_span(&self, at: &str, node: &Node) -> Option<Range<usize>> {
        let mut path = format!("{at}.runs-on");
        let mut value = node.get("runs-on")?;
        if let Node::Map(_) = value {
            path.push_str(".labels");
            value = value.get("labels")?;
        }
        let written = |path: &str, value: &Node| {
            let Node::Str(label) = value else {
                return None;
            };
            let start = self.spans.get(path)?.start;
            let rest = self.text.get(start..)?;
            if rest.starts_with(label.as_str()) {
                return Some(start..start + label.len());
            }
            let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
            let closed = rest[1..].strip_prefix(label.as_str())?.starts_with(quote);
            closed.then(|| start..start + label.len() + 2)
        };
        let Node::Seq(items) = value else {
            return written(&path, value);
        };
        let mut span: Option<Range<usize>> = None;
        for (index, item) in items.iter().enumerate() {
            let item = written(&format!("{path}.{index}"), item)?;
            span = Some(span.map_or(item.start, |span| span.start)..item.end);
        }
        span
    }

    fn uses(&self, node: &Node) -> Uses {
        let mut actions = BTreeSet::new();
        let mut docker = false;
        for step in steps(node) {
            if let Some(Node::Str(action)) = step.get("uses") {
                docker |= action.starts_with("docker://") || action.starts_with("docker/");
                actions.insert(action.as_str());
            }
        }
        let image = |container: &Node| {
            string(container).or_else(|| container.get("image").and_then(string))
        };
        let container = node.get("container").and_then(image);
        let services: Vec<String> = match node.get("services") {
            Some(Node::Map(services)) => services
                .iter()
                .map(|(name, service)| image(service).unwrap_or_else(|| name.clone()))
                .collect(),
            _ => Vec::new(),
        };
        let mut secrets = self.secrets.clone();
        scan_secrets(node, &mut secrets);
        if matches!(node.get("secrets"), Some(Node::Str(s)) if s == "inherit") {
            secrets.insert("*");
        }
        Uses {
            docker: docker || container.is_some() || !services.is_empty(),
            actions: actions.into_iter().map(str::to_owned).collect(),
            workflow: node.get("uses").and_then(string),
            container,
            services,
            secrets: secrets.into_iter().map(str::to_owned).collect(),
            environment: node.get("environment").and_then(|environment| {
                string(environment).or_else(|| environment.get("name").and_then(string))
            }),
            permissions: permissions(node.get("permissions").or(self.permissions)),
        }
    }
}

fn steps(job: &Node) -> &[Node] {
    match job.get("steps") {
        Some(Node::Seq(steps)) => steps,
        _ => &[],
    }
}

fn permissions(node: Option<&Node>) -> Vec<(String, String)> {
    match node {
        Some(Node::Map(scopes)) => scopes
            .iter()
            .filter_map(|(scope, access)| Some((scope.clone(), string(access)?)))
            .collect(),
        Some(Node::Str(all)) => all
            .strip_suffix("-all")
            .map(|access| ("all".to_owned(), access.to_owned()))
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

fn string(node: &Node) -> Option<String> {
    match node {
        Node::Str(text) => Some(text.clone()),
        Node::Int(number) => Some(number.to_string()),
        Node::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn is_name(text: &str) -> bool {
    text.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn declared(node: &Node) -> Option<Declared> {
    let labels = |node: &Node| match node {
        Node::Seq(items) => items.iter().map(string).collect(),
        one => Some(vec![string(one)?]),
    };
    let declared = match node {
        Node::Map(_) => Declared {
            labels: match node.get("labels") {
                Some(value) => labels(value)?,
                None => Vec::new(),
            },
            group: node.get("group").and_then(string),
        },
        value => Declared {
            labels: labels(value)?,
            group: None,
        },
    };
    (!declared.labels.is_empty() || declared.group.is_some()).then_some(declared)
}

/// Every label set the labels can become once the matrix is applied, never fewer: `include` adds
/// its values beside the axes', and `exclude` is not subtracted. Labels that hold any other
/// expression, or more combinations than [`MAX_VARIANTS`], come back as they are written, and
/// [`classify`] keeps an unresolved label where it is.
fn variants(labels: &[String], matrix: Option<&Node>) -> Vec<Vec<String>> {
    resolved(labels, matrix).unwrap_or_else(|| vec![labels.to_vec()])
}

fn resolved(labels: &[String], matrix: Option<&Node>) -> Option<Vec<Vec<String>>> {
    let mut references: Vec<(&str, Vec<String>)> = Vec::new();
    let mut total = 1usize;
    for label in labels {
        let mut rest = label.as_str();
        while let Some((_, expression, after)) = next_expression(rest)? {
            rest = after;
            if references.iter().any(|(known, _)| *known == expression) {
                continue;
            }
            let values = matrix_values(matrix?, expression)?;
            total = total.saturating_mul(values.len());
            if total > MAX_VARIANTS {
                return None;
            }
            references.push((expression, values));
        }
    }
    let mut out: Vec<Vec<String>> = Vec::with_capacity(total);
    for mut combination in 0..total {
        let chosen: Vec<(&str, &str)> = references
            .iter()
            .map(|(expression, values)| {
                let value = &values[combination % values.len()];
                combination /= values.len();
                (*expression, value.as_str())
            })
            .collect();
        let mut set = Vec::with_capacity(labels.len());
        for label in labels {
            let (mut text, mut rest) = (String::with_capacity(label.len()), label.as_str());
            while let Some((before, expression, after)) = next_expression(rest)? {
                text.push_str(before);
                text.push_str(chosen.iter().find(|(known, _)| *known == expression)?.1);
                rest = after;
            }
            text.push_str(rest);
            set.push(text);
        }
        if !out.contains(&set) {
            out.push(set);
        }
    }
    Some(out)
}

/// The text before the next `${{ }}`, what the braces hold, and the text after. The outer `None` is
/// an expression that never closes.
fn next_expression(text: &str) -> Option<Option<(&str, &str, &str)>> {
    let Some((before, rest)) = text.split_once("${{") else {
        return Some(None);
    };
    let (expression, after) = rest.split_once("}}")?;
    Some(Some((before, expression.trim(), after)))
}

/// The distinct values `matrix.<key>` takes over a matrix's axes and `include` entries, or `None`
/// when the expression is something else or any of its values cannot be read from the file.
fn matrix_values(matrix: &Node, expression: &str) -> Option<Vec<String>> {
    let (context, path) = expression.split_once('.')?;
    if !context.eq_ignore_ascii_case("matrix") || !path.split('.').all(is_name) {
        return None;
    }
    let mut keys = path.split('.');
    let axis = keys.next()?;
    let include = match matrix.get("include") {
        Some(Node::Seq(entries)) => entries.as_slice(),
        Some(_) => return None,
        None => &[],
    };
    let mut stated: Vec<&Node> = Vec::new();
    match (matrix, member(matrix, axis)) {
        (Node::Map(_), Some(Node::Seq(values))) => stated.extend(values),
        (Node::Map(_), None) => {}
        _ => return None,
    }
    for entry in include {
        if !matches!(entry, Node::Map(_)) {
            return None;
        }
        stated.extend(member(entry, axis));
    }
    let mut out: Vec<String> = Vec::new();
    for value in stated {
        let value = string(keys.clone().try_fold(value, member)?)?;
        if !out.contains(&value) {
            out.push(value);
            if out.len() > MAX_VARIANTS {
                return None;
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A key as an expression names it: without regard to case.
fn member<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    let Node::Map(entries) = node else {
        return None;
    };
    entries
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

/// The secrets every `${{ }}` under a node names, by name only.
fn scan_secrets<'a>(node: &'a Node, names: &mut BTreeSet<&'a str>) {
    match node {
        Node::Str(text) => {
            let mut rest = text.as_str();
            while let Some(Some((_, expression, after))) = next_expression(rest) {
                expression_secrets(expression, names);
                rest = after;
            }
        }
        Node::Seq(items) => items.iter().for_each(|item| scan_secrets(item, names)),
        Node::Map(entries) => entries
            .iter()
            .for_each(|(_, value)| scan_secrets(value, names)),
        _ => {}
    }
}

fn expression_secrets<'a>(expression: &'a str, names: &mut BTreeSet<&'a str>) {
    const CONTEXT: &str = "secrets";
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let bytes = expression.as_bytes();
    let mut at = 0;
    while at + CONTEXT.len() <= bytes.len() {
        let end = at + CONTEXT.len();
        let whole = bytes[at..end].eq_ignore_ascii_case(CONTEXT.as_bytes())
            && (at == 0 || !(word(bytes[at - 1]) || bytes[at - 1] == b'.'))
            && bytes.get(end).is_none_or(|b| !word(*b));
        if !whole {
            at += 1;
            continue;
        }
        let rest = expression[end..].trim_start();
        let quoted = rest
            .strip_prefix('[')
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix(['\'', '"']));
        let name = quoted
            .or_else(|| rest.strip_prefix('.'))
            .map(|name| name.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
            .and_then(|mut parts| parts.next())
            .filter(|name| !name.is_empty());
        names.insert(name.unwrap_or("*"));
        at = end;
    }
}

/// The byte offset each line starts at.
fn line_starts(text: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(text.match_indices('\n').map(|(at, _)| at + 1))
        .collect()
}

/// The 1-based line a byte is on.
fn line_at(starts: &[usize], at: usize) -> usize {
    starts.partition_point(|start| *start <= at)
}
