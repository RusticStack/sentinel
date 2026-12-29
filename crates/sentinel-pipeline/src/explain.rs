//! Derived from the compiled form alone: runtime inputs stay unresolved, and secret values are never shown.
use serde::Serialize;

use crate::{
    compile::CompiledPipeline,
    expr::{Expr, Phase, Template},
    policy::Triggers,
    run::ImageRef,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Explanation {
    pub schema: &'static str,
    /// The named pipeline this view is of; `null` for a document's unnamed pipeline.
    pub pipeline: Option<String>,
    pub digest: String,
    /// The check names this pipeline publishes, and the inputs a manual dispatch may pass.
    pub aggregate_check: String,
    pub inputs: Vec<InputExplanation>,
    pub triggers: Vec<&'static str>,
    pub trigger_filters: Vec<TriggerFilterExplanation>,
    pub paths: Vec<String>,
    pub concurrency: Option<ConcurrencyExplanation>,
    pub jobs: Vec<JobExplanation>,
    pub requires: Requirements,
    pub unresolved: Vec<Unresolved>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InputExplanation {
    pub name: String,
    pub kind: &'static str,
    /// The bound as a refusal states it.
    pub bound: String,
    pub default: Option<String>,
    pub required: bool,
    pub description: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TriggerFilterExplanation {
    pub kind: &'static str,
    pub branches: Vec<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConcurrencyExplanation {
    pub group: String,
    pub cancel_in_progress: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JobExplanation {
    pub name: String,
    pub needs: Vec<String>,
    pub image: String,
    pub image_pinned: bool,
    pub condition: Option<String>,
    pub paths: Vec<String>,
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    pub timeout_secs: u64,
    pub steps: Vec<StepExplanation>,
    pub caches: Vec<CacheExplanation>,
    pub artifacts: Vec<String>,
    pub locks: Vec<LockExplanation>,
    /// The steps may run again after an infrastructure fault.
    pub repeatable: bool,
    /// A failure of the job does not fail the run.
    pub may_fail: bool,
    /// What somebody has to answer before the job starts.
    pub approval: Option<ApprovalExplanation>,
    /// The job has a Docker engine of its own.
    pub docker: bool,
    pub secrets: Vec<String>,
    /// What the job's GitHub token may do, each as scope and access; empty when it gets none.
    pub permissions: Vec<(&'static str, &'static str)>,
    /// The step outputs this job publishes to the jobs that need it.
    pub outputs: Vec<String>,
    /// The artifacts this job takes from the jobs it needs, as `<job>/<artifact>` into their directory.
    pub handoff: Vec<HandoffExplanation>,
    pub finalizer: Option<FinalizerExplanation>,
    /// The run's own checkout: how much history it needs, and what is fetched beside it.
    pub history: String,
    pub checkouts: Vec<CheckoutExplanation>,
    /// Present when submodules are fetched: the repositories whose own access is used for them.
    pub submodules: Option<Vec<String>>,
    pub lfs: bool,
    /// The task-result reuse declaration, when the job opted in: what a served result covers and restores.
    pub reuse: Option<ReuseExplanation>,
    /// The containers that run beside the job, by the name it reaches them by.
    pub services: Vec<ServiceExplanation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalExplanation {
    pub ask: String,
    pub by: &'static str,
    pub not_author: bool,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceExplanation {
    pub name: String,
    pub image: String,
    pub image_pinned: bool,
    /// What the image starts with instead of its own command; empty for its own.
    pub command: Vec<String>,
    pub ready: Option<String>,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReuseExplanation {
    pub inputs: Vec<String>,
    pub paths: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HandoffExplanation {
    pub from: String,
    pub artifact: String,
    /// Absent when the files go back to where they were.
    pub into: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FinalizerExplanation {
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LockExplanation {
    pub name: String,
    pub wait_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CheckoutExplanation {
    pub repo: String,
    pub path: String,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub history: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StepExplanation {
    pub id: String,
    pub condition: Option<String>,
    pub timeout_secs: u64,
    /// A failure of the step does not fail the job.
    pub may_fail: bool,
    pub outputs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CacheExplanation {
    pub name: String,
    pub class: &'static str,
    pub key: String,
    pub key_known: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Requirements {
    pub repository_read: bool,
    /// The other repositories the pipeline's jobs check out, by the name they have in the run's tenant.
    pub repositories: Vec<String>,
    pub secrets: Vec<String>,
    pub caches: Vec<String>,
    pub artifacts: Vec<String>,
    pub unpinned_images: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Unresolved {
    pub path: String,
    pub expression: String,
    pub resolves_at: &'static str,
}

const fn phase_name(p: Phase) -> &'static str {
    match p {
        Phase::Compile => "compile",
        Phase::Dispatch => "dispatch",
        Phase::Schedule => "schedule",
        Phase::Worker => "worker",
    }
}

fn trigger_kinds(on: &Triggers) -> Vec<&'static str> {
    let mut kinds = Vec::with_capacity(5);
    if on.push.is_some() {
        kinds.push("push");
    }
    if on.pull_request.is_some() {
        kinds.push("pull_request");
    }
    if on.merge_group.is_some() {
        kinds.push("merge_group");
    }
    if on.tag.is_some() {
        kinds.push("tag");
    }
    if on.delete.is_some() {
        kinds.push("delete");
    }
    if on.manual {
        kinds.push("manual");
    }
    kinds
}

fn trigger_filters(on: &Triggers) -> Vec<TriggerFilterExplanation> {
    let mut out = Vec::with_capacity(4);
    for (kind, filter) in [
        ("push", &on.push),
        ("pull_request", &on.pull_request),
        ("merge_group", &on.merge_group),
        ("tag", &on.tag),
        ("delete", &on.delete),
    ] {
        if let Some(filter) = filter {
            out.push(TriggerFilterExplanation {
                kind,
                branches: filter.branches.clone(),
                tags: filter.tags.clone(),
            });
        }
    }
    out
}

fn note_expr(out: &mut Vec<Unresolved>, path: String, e: &Expr) {
    let phase = e.min_phase();
    if phase > Phase::Compile {
        out.push(Unresolved {
            path,
            expression: e.to_string(),
            resolves_at: phase_name(phase),
        });
    }
}

fn note_template(out: &mut Vec<Unresolved>, path: String, t: &Template) {
    let phase = t.min_phase();
    if phase > Phase::Compile {
        out.push(Unresolved {
            path,
            expression: t.to_string(),
            resolves_at: phase_name(phase),
        });
    }
}

/// A required input has no value until a dispatch supplies one; a defaulted one is known already.
fn note_input(out: &mut Vec<Unresolved>, name: &str, required: bool) {
    if required {
        out.push(Unresolved {
            path: format!("inputs.{name}"),
            expression: format!("inputs.{name}"),
            resolves_at: "dispatch",
        });
    }
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) {
        v.push(s.to_owned());
    }
}

impl Explanation {
    pub fn of(p: &CompiledPipeline) -> Explanation {
        let mut unresolved = Vec::new();
        let mut requires = Requirements {
            repository_read: true,
            ..Requirements::default()
        };
        let concurrency = p.concurrency.as_ref().map(|c| {
            note_template(&mut unresolved, "concurrency.group".into(), &c.group);
            ConcurrencyExplanation {
                group: c.group.to_string(),
                cancel_in_progress: c.cancel_in_progress,
            }
        });
        let mut jobs = Vec::with_capacity(p.jobs.len());
        for j in &p.jobs {
            let s = &j.spec;
            let pinned = ImageRef::parse(&s.image).is_ok_and(|r| r.is_pinned());
            if !pinned {
                push_unique(&mut requires.unpinned_images, &s.image);
            }
            if let Some(c) = &s.condition {
                note_expr(&mut unresolved, format!("jobs.{}.if", j.name), c);
            }
            let mut note_env = |path: String, env: &[(String, Template)]| {
                for (name, value) in env {
                    note_template(&mut unresolved, format!("{path}.env.{name}"), value);
                }
            };
            note_env(format!("jobs.{}", j.name), &s.env);
            for st in &s.steps {
                note_env(format!("jobs.{}.steps.{}", j.name, st.id), &st.env);
            }
            if let Some(finalize) = &s.finalize {
                note_env(format!("jobs.{}.finalize", j.name), &finalize.env);
            }
            let steps = s
                .steps
                .iter()
                .map(|st| {
                    if let Some(c) = &st.condition {
                        note_expr(
                            &mut unresolved,
                            format!("jobs.{}.steps.{}.if", j.name, st.id),
                            c,
                        );
                    }
                    StepExplanation {
                        id: st.id.clone(),
                        condition: st.condition.as_ref().map(ToString::to_string),
                        timeout_secs: st.timeout_secs.unwrap_or(s.timeout_secs),
                        may_fail: st.may_fail,
                        outputs: st.outputs.clone(),
                    }
                })
                .collect();
            let caches = s
                .cache
                .iter()
                .map(|c| {
                    note_template(
                        &mut unresolved,
                        format!("jobs.{}.cache.{}.key", j.name, c.name),
                        &c.key,
                    );
                    push_unique(&mut requires.caches, &c.name);
                    CacheExplanation {
                        name: c.name.clone(),
                        class: c.class.as_str(),
                        key: c.key.to_string(),
                        key_known: c.key.is_literal(),
                    }
                })
                .collect();
            for a in &s.artifacts {
                push_unique(&mut requires.artifacts, &a.name);
            }
            for name in &s.secrets {
                push_unique(&mut requires.secrets, name);
            }
            for name in s.repositories() {
                push_unique(&mut requires.repositories, name);
            }
            let services = s
                .services
                .iter()
                .map(|service| {
                    let image_pinned = ImageRef::parse(&service.image).is_ok_and(|r| r.is_pinned());
                    if !image_pinned {
                        push_unique(&mut requires.unpinned_images, &service.image);
                    }
                    ServiceExplanation {
                        name: service.name.clone(),
                        image: service.image.clone(),
                        image_pinned,
                        command: service.command.clone(),
                        ready: service.ready.clone(),
                        timeout_secs: service.timeout_secs,
                    }
                })
                .collect();
            jobs.push(JobExplanation {
                services,
                name: j.name.clone(),
                needs: j
                    .needs
                    .iter()
                    .map(|&i| p.jobs[i as usize].name.clone())
                    .collect(),
                image: crate::schema::shown_image(&s.image).to_owned(),
                image_pinned: pinned,
                condition: s.condition.as_ref().map(ToString::to_string),
                paths: s.paths.clone(),
                cpu_millis: s.resources.cpu_millis,
                memory_bytes: s.resources.memory_bytes,
                disk_bytes: s.resources.disk_bytes,
                timeout_secs: s.timeout_secs,
                steps,
                caches,
                artifacts: s.artifacts.iter().map(|a| a.name.clone()).collect(),
                locks: s
                    .locks
                    .iter()
                    .map(|lock| LockExplanation {
                        name: lock.name.clone(),
                        wait_secs: lock.wait_secs,
                    })
                    .collect(),
                repeatable: s.repeatable,
                may_fail: s.may_fail,
                approval: s.approval.as_ref().map(|approval| ApprovalExplanation {
                    ask: approval.ask.clone(),
                    by: approval.by.as_str(),
                    not_author: approval.not_author,
                    timeout_secs: approval.timeout_secs,
                }),
                docker: s.docker,
                secrets: s.secrets.clone(),
                permissions: s
                    .permissions
                    .iter()
                    .map(|p| (p.scope.as_str(), p.access.as_str()))
                    .collect(),
                outputs: s.outputs.clone(),
                handoff: s
                    .handoff
                    .iter()
                    .map(|h| HandoffExplanation {
                        from: h.from.clone(),
                        artifact: h.artifact.clone(),
                        into: h.into.clone(),
                    })
                    .collect(),
                finalizer: s.finalize.as_ref().map(|f| FinalizerExplanation {
                    timeout_secs: f.timeout_secs,
                }),
                history: s.history.label(),
                checkouts: s
                    .checkouts
                    .iter()
                    .map(|c| CheckoutExplanation {
                        repo: c.repo.clone(),
                        path: c.path.clone(),
                        ref_name: c.ref_name.clone(),
                        history: c.history.label(),
                    })
                    .collect(),
                submodules: s.submodules.as_ref().map(|s| s.private.clone()),
                lfs: s.lfs,
                reuse: s.reuse.as_ref().map(|r| ReuseExplanation {
                    inputs: r.inputs.clone(),
                    paths: r.paths.clone(),
                }),
            });
        }
        requires.secrets.sort();
        let inputs = p
            .inputs
            .iter()
            .map(|(name, spec)| {
                note_input(&mut unresolved, name, spec.default.is_none());
                InputExplanation {
                    name: name.clone(),
                    kind: spec.kind.type_name(),
                    bound: spec.kind.bound(),
                    default: spec.default.as_ref().map(|v| match v {
                        crate::input::InputValue::Str(s) => s.clone(),
                        crate::input::InputValue::Bool(b) => b.to_string(),
                        crate::input::InputValue::Int(i) => i.to_string(),
                    }),
                    required: spec.default.is_none(),
                    description: spec.description.clone(),
                }
            })
            .collect();
        Explanation {
            schema: "sentinel.explain/1",
            pipeline: p.name.clone(),
            digest: format!("{:032x}", p.digest),
            aggregate_check: p.aggregate_check(),
            inputs,
            triggers: trigger_kinds(&p.on),
            paths: p.paths.clone(),
            trigger_filters: trigger_filters(&p.on),
            concurrency,
            jobs,
            requires,
            unresolved,
        }
    }

    pub fn render_text(&self) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        if let Some(name) = &self.pipeline {
            let _ = writeln!(s, "pipeline {name} (check {})", self.aggregate_check);
        }
        let _ = writeln!(s, "pipeline digest {}", self.digest);
        let _ = writeln!(s, "triggers: {}", self.triggers.join(", "));
        for filter in &self.trigger_filters {
            if filter.branches.is_empty() && filter.tags.is_empty() {
                continue;
            }
            let patterns: Vec<&str> = filter
                .branches
                .iter()
                .chain(filter.tags.iter())
                .map(String::as_str)
                .collect();
            let _ = writeln!(s, "  {} on {}", filter.kind, patterns.join(", "));
        }
        if !self.paths.is_empty() {
            let _ = writeln!(s, "paths: {}", self.paths.join(", "));
        }
        if let Some(c) = &self.concurrency {
            let _ = writeln!(
                s,
                "concurrency: {} (cancel in progress: {})",
                c.group, c.cancel_in_progress
            );
        }
        for i in &self.inputs {
            let _ = writeln!(
                s,
                "input {}: {} ({}){}{}{}",
                i.name,
                i.kind,
                i.bound,
                match &i.default {
                    Some(default) => format!(", default {default}"),
                    None => String::new(),
                },
                if i.required { ", required" } else { "" },
                match &i.description {
                    Some(text) => format!(": {text}"),
                    None => String::new(),
                }
            );
        }
        for j in &self.jobs {
            let _ = writeln!(s, "\njob {}", j.name);
            if !j.needs.is_empty() {
                let _ = writeln!(s, "  needs: {}", j.needs.join(", "));
            }
            let _ = writeln!(
                s,
                "  image: {}{}",
                j.image,
                if j.image_pinned {
                    ""
                } else {
                    " (unpinned: resolved at first pull)"
                }
            );
            for service in &j.services {
                let _ = writeln!(
                    s,
                    "  service {}: {}{}{}",
                    service.name,
                    service.image,
                    if service.command.is_empty() {
                        String::new()
                    } else {
                        format!(" {:?}", service.command)
                    },
                    match &service.ready {
                        Some(check) => format!(
                            "; ready when `{}` succeeds, within {} s",
                            check.trim(),
                            service.timeout_secs
                        ),
                        None => "; ready when it has started".to_owned(),
                    }
                );
            }
            if let Some(c) = &j.condition {
                let _ = writeln!(s, "  if: {c}");
            }
            if !j.paths.is_empty() {
                let _ = writeln!(s, "  paths: {}", j.paths.join(", "));
            }
            let _ = writeln!(
                s,
                "  resources: {} cores, {} MiB memory, {} GiB disk; timeout {}s",
                j.cpu_millis as f64 / 1000.0,
                j.memory_bytes >> 20,
                j.disk_bytes >> 30,
                j.timeout_secs
            );
            for st in &j.steps {
                let _ = write!(s, "  step {} (timeout {}s)", st.id, st.timeout_secs);
                if let Some(c) = &st.condition {
                    let _ = write!(s, " if {c}");
                }
                if !st.outputs.is_empty() {
                    let _ = write!(s, ", outputs {}", st.outputs.join(", "));
                }
                s.push('\n');
            }
            for c in &j.caches {
                let _ = writeln!(
                    s,
                    "  cache {} [{}]: key {}{}",
                    c.name,
                    c.class,
                    c.key,
                    if c.key_known {
                        ""
                    } else {
                        " (resolved by worker)"
                    }
                );
            }
            if !j.artifacts.is_empty() {
                let _ = writeln!(s, "  artifacts: {}", j.artifacts.join(", "));
            }
            for lock in &j.locks {
                let _ = writeln!(
                    s,
                    "  lock {} (exclusive, waits at most {}s)",
                    lock.name, lock.wait_secs
                );
            }
            if j.repeatable {
                let _ = writeln!(s, "  runs again after an infrastructure fault");
            }
            if j.may_fail {
                let _ = writeln!(s, "  may fail without failing the run");
            }
            if let Some(approval) = &j.approval {
                let _ = writeln!(
                    s,
                    "  waits for an approval ({}{}, at most {} s): {}",
                    approval.by,
                    if approval.not_author {
                        ", not who caused the run"
                    } else {
                        ""
                    },
                    approval.timeout_secs,
                    approval.ask
                );
            }
            if j.docker {
                let _ = writeln!(s, "  has a Docker engine, in a microVM");
            }
            if !j.secrets.is_empty() {
                let _ = writeln!(s, "  secrets: {}", j.secrets.join(", "));
            }
            if !j.permissions.is_empty() {
                let named: Vec<String> = j
                    .permissions
                    .iter()
                    .map(|(scope, access)| format!("{scope} {access}"))
                    .collect();
                let _ = writeln!(s, "  GitHub token: {}", named.join(", "));
            }
            if !j.outputs.is_empty() {
                let _ = writeln!(s, "  outputs: {}", j.outputs.join(", "));
            }
            for h in &j.handoff {
                let _ = write!(s, "  handoff {}/{}", h.from, h.artifact);
                let _ = match &h.into {
                    Some(into) => writeln!(s, " into {into}"),
                    None => writeln!(s),
                };
            }
            if let Some(f) = &j.finalizer {
                let _ = writeln!(
                    s,
                    "  finalizer (timeout {}s, never changes the verdict)",
                    f.timeout_secs
                );
            }
            if j.history != "shallow" {
                let _ = writeln!(s, "  checkout history: {}", j.history);
            }
            if let Some(private) = &j.submodules {
                let _ = match private.as_slice() {
                    [] => writeln!(s, "  submodules"),
                    named => writeln!(s, "  submodules, private: {}", named.join(", ")),
                };
            }
            if j.lfs {
                let _ = writeln!(s, "  Git LFS files");
            }
            for c in &j.checkouts {
                let _ = writeln!(
                    s,
                    "  checkout {} at {} ({}), history {}",
                    c.repo, c.path, c.ref_name, c.history
                );
            }
            if let Some(reuse) = &j.reuse {
                let _ = writeln!(
                    s,
                    "  reuse: inputs [{}] paths [{}]",
                    reuse.inputs.join(", "),
                    reuse.paths.join(", ")
                );
            }
        }
        let _ = writeln!(s, "\nrequires:");
        let _ = writeln!(s, "  repository read access");
        for repo in &self.requires.repositories {
            let _ = writeln!(s, "  read access to repository {repo}");
        }
        for name in &self.requires.secrets {
            let _ = writeln!(
                s,
                "  secret {name} granted to this repository (value not checked offline)"
            );
        }
        for name in &self.requires.caches {
            let _ = writeln!(s, "  cache scope {name}");
        }
        for name in &self.requires.artifacts {
            let _ = writeln!(s, "  artifact storage for {name}");
        }
        for img in &self.requires.unpinned_images {
            let _ = writeln!(s, "  registry access to resolve {img}");
        }
        if !self.unresolved.is_empty() {
            let _ = writeln!(s, "\nunresolved until runtime:");
            for u in &self.unresolved {
                let _ = writeln!(s, "  {} = {} (at {})", u.path, u.expression, u.resolves_at);
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile_str;

    #[test]
    fn explanation_lists_requirements_and_unresolved_inputs_without_values() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/pipelines/valid/conditions.yml"
        ))
        .unwrap()
        .replace("\r\n", "\n")
        .replace(
            "    image: busybox\n    cache:",
            "    image: busybox\n    secrets: [DEPLOY_TOKEN]\n    cache:",
        );
        let p = compile_str(&text).unwrap();
        let e = Explanation::of(&p);
        assert_eq!(
            e.jobs.iter().map(|j| j.name.as_str()).collect::<Vec<_>>(),
            ["test", "report"]
        );
        assert_eq!(e.jobs[1].needs, ["test"]);
        assert!(!e.jobs[1].image_pinned);
        assert_eq!(e.requires.secrets, ["DEPLOY_TOKEN"]);
        assert_eq!(e.requires.caches, ["deps"]);
        assert_eq!(e.requires.unpinned_images, ["busybox"]);
        assert!(e.requires.repository_read);
        let cache = &e.jobs[1].caches[0];
        assert!(!cache.key_known);
        assert_eq!(cache.class, "dependencies");
        assert!(
            cache
                .key
                .contains("hash_files('Cargo.lock', 'crates/*/Cargo.toml')")
        );
        let paths: Vec<&str> = e.unresolved.iter().map(|u| u.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "concurrency.group",
                "jobs.test.steps.main-only.if",
                "jobs.report.if",
                "jobs.report.steps.on-failure.if",
                "jobs.report.cache.deps.key"
            ]
        );
        assert_eq!(e.unresolved[4].resolves_at, "worker");
        assert_eq!(e.unresolved[2].resolves_at, "schedule");
        let text = e.render_text();
        assert!(text.contains("secret DEPLOY_TOKEN granted"));
        assert!(text.contains("cache deps [dependencies]: key"));
        assert!(text.contains("resolved by worker"));
        assert!(!text.contains("sha256"), "no invented hash values");
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"schema\":\"sentinel.explain/1\""));
        assert!(json.contains("\"class\":\"dependencies\""));
    }

    #[test]
    fn explanation_reports_each_cache_class() {
        let text = "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    cache:\n      - name: dl\n        class: downloads\n        key: k1\n        paths: [/root/.cargo/registry]\n      - name: obj\n        class: compiler\n        key: k2\n        paths: [target]\n    steps:\n      - id: s\n        run: echo\n";
        let p = compile_str(text).unwrap();
        let e = Explanation::of(&p);
        assert_eq!(e.jobs[0].caches[0].class, "downloads");
        assert_eq!(e.jobs[0].caches[1].class, "compiler");
        let text = e.render_text();
        assert!(text.contains("cache dl [downloads]: key k1"));
        assert!(text.contains("cache obj [compiler]: key k2"));
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"class\":\"downloads\""));
        assert!(json.contains("\"class\":\"compiler\""));
    }

    #[test]
    fn explanation_names_every_checkout_a_job_declares() {
        let text = "schema: 1\non: [push]\njobs:\n  a:\n    image: busybox\n    checkout:\n      history: full\n      repositories:\n        - {repo: shared, path: vendor/shared, ref: refs/heads/main, history: {depth: 20}}\n    steps:\n      - id: s\n        run: echo\n";
        let e = Explanation::of(&compile_str(text).unwrap());
        assert_eq!(e.jobs[0].history, "full");
        assert_eq!(e.jobs[0].checkouts[0].repo, "shared");
        assert_eq!(e.jobs[0].checkouts[0].history, "20");
        assert_eq!(e.requires.repositories, ["shared"]);
        let text = e.render_text();
        assert!(text.contains("checkout history: full"), "{text}");
        assert!(
            text.contains("checkout shared at vendor/shared (refs/heads/main), history 20"),
            "{text}"
        );
        let json = serde_json::to_string(&e).unwrap();
        assert!(
            json.contains("\"checkouts\":[{\"repo\":\"shared\""),
            "{json}"
        );
    }
}
