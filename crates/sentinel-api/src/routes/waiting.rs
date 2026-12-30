//! Why a job waits, on the wire: a `code`, the facts that belong to it, and the same in words as `text`.

use sentinel_pipeline::ResourcePolicy;
use sentinel_protocol::negotiate::Capabilities as C;
use sentinel_store::dispatch::{Machine, Machines, WaitReason, runtime_names};
use serde_json::{Value, json};

pub(super) fn wait_reason_json(reason: &WaitReason) -> Value {
    use WaitReason as R;
    let mut out = match reason {
        R::Dependency => json!({ "code": "dependency" }),
        R::Approval => json!({ "code": "approval" }),
        R::Policy(what) => json!({ "code": "policy", "detail": what }),
        R::NoWorker { pools } => json!({ "code": "no_worker", "pools": pools }),
        R::NoMatchingWorker {
            cpu_millis,
            memory_bytes,
            closest,
        } => {
            let (cpu_short, memory_short) = reason.short();
            let usual = ResourcePolicy::DEFAULT.default;
            json!({
                "code": "no_matching_worker",
                "cpu_millis": cpu_millis,
                "memory_bytes": memory_bytes,
                "cpu_short": cpu_short,
                "memory_short": memory_short,
                "usual_size": *cpu_millis == i64::from(usual.cpu_millis) && u64::try_from(*memory_bytes) == Ok(usual.memory_bytes),
                "closest": closest.as_ref().map(|(worker, cpu, memory)| {
                    let mut out = machine(worker);
                    out["cpu_millis"] = json!(cpu);
                    out["memory_bytes"] = json!(memory);
                    out
                }),
            })
        }
        R::DiskShort {
            disk_bytes,
            closest,
        } => json!({
            "code": "disk_short",
            "disk_bytes": disk_bytes,
            "disk_short": closest.as_ref().map(|c| disk_bytes - c.1),
            "closest": closest.as_ref().map(|(worker, disk)| {
                let mut out = machine(worker);
                out["disk_bytes"] = json!(disk);
                out
            }),
        }),
        R::ArchMismatch { arch, have } => {
            json!({ "code": "arch_mismatch", "arch": arch, "have": have })
        }
        R::LabelMissing {
            arch,
            labels,
            nowhere,
            closest,
        } => json!({
            "code": "label_missing",
            "arch": arch,
            "labels": labels,
            "nowhere": nowhere,
            "closest": closest.as_ref().map(|(worker, lacks)| {
                let mut out = machine(worker);
                out["lacks"] = json!(lacks);
                out
            }),
        }),
        R::RuntimeMissing { runtime, have } => {
            let asked = runtime_names(*runtime);
            let asked = asked.first();
            json!({
                "code": "runtime_missing",
                "os": asked.map(|(os, _)| os),
                "isolation": asked.and_then(|(_, isolation)| isolation.first()),
                "docker": C(*runtime as u64).contains(C::DOCKER),
                "have": have.iter().flat_map(|runtime| runtime_names(*runtime)).map(|(os, isolation)| {
                    json!({ "os": os, "isolation": isolation })
                }).collect::<Vec<_>>(),
            })
        }
        R::ConcurrencyLimit => json!({ "code": "concurrency_limit" }),
        R::ResourceLock { resource } => json!({ "code": "resource_lock", "resource": resource }),
        R::WorkerOffline(machines) => of_machines("worker_offline", machines),
        R::Bound(bound) => json!({
            "code": if bound.organization() { "organization_bound" } else { "repository_bound" }
        }),
        R::OwnJobs => json!({ "code": "own_jobs" }),
        R::FreeWorker => json!({ "code": "free_worker" }),
        R::Capacity => json!({ "code": "capacity" }),
        R::Drain(machines) => of_machines("drain", machines),
        R::FairnessHold(_) => json!({ "code": "fairness_hold" }),
        R::OwnFirst(_) => json!({ "code": "own_first" }),
        R::LocalityWait => json!({ "code": "locality_wait" }),
        R::RunsAgain => json!({ "code": "runs_again" }),
        R::HeldOff(machines) => of_machines("held_off", machines),
        R::Ready => json!({ "code": "ready" }),
    };
    out["text"] = json!(reason.text());
    out
}

fn machine(machine: &Machine) -> Value {
    json!({ "id": machine.id.to_string(), "name": machine.name })
}

fn of_machines(code: &str, machines: &Machines) -> Value {
    json!({
        "code": code,
        "workers": machines.named.iter().map(machine).collect::<Vec<_>>(),
        "more": machines.more,
    })
}

#[cfg(test)]
mod tests {
    use sentinel_core::WorkerId;
    use sentinel_store::dispatch::{Bound, First};

    use super::*;

    #[test]
    fn every_reason_carries_its_facts_and_its_words() {
        use WaitReason as R;
        let id = WorkerId::new();
        let near = || Machine {
            id,
            name: "builder-1".into(),
        };
        let gib = 1i64 << 30;
        let container = C::OS_LINUX.union(C::ISOLATION_CONTAINER).0 as i64;
        for (reason, expected) in [
            (
                R::NoWorker { pools: 0 },
                json!({ "code": "no_worker", "pools": 0, "text": "its organization has no worker" }),
            ),
            (
                R::NoMatchingWorker {
                    cpu_millis: 32_000,
                    memory_bytes: 64 * gib,
                    closest: Some((near(), 8_000, 128 * gib)),
                },
                json!({
                    "code": "no_matching_worker", "cpu_millis": 32_000, "memory_bytes": 64 * gib,
                    "cpu_short": 24_000, "memory_short": 0, "usual_size": false,
                    "closest": { "id": id.to_string(), "name": "builder-1", "cpu_millis": 8_000, "memory_bytes": 128 * gib },
                    "text": "no worker is large enough for 32 cores and 64 GiB of memory; the closest, builder-1, has 8 cores and 128 GiB",
                }),
            ),
            (
                R::NoMatchingWorker {
                    cpu_millis: 2_000,
                    memory_bytes: 4 * gib,
                    closest: None,
                },
                json!({
                    "code": "no_matching_worker", "cpu_millis": 2_000, "memory_bytes": 4 * gib,
                    "cpu_short": 2_000, "memory_short": 4 * gib, "usual_size": true, "closest": null,
                    "text": "no worker is large enough for 2 cores and 4 GiB of memory",
                }),
            ),
            (
                R::DiskShort {
                    disk_bytes: 40 * gib,
                    closest: Some((near(), 20 * gib)),
                },
                json!({
                    "code": "disk_short", "disk_bytes": 40 * gib, "disk_short": 20 * gib,
                    "closest": { "id": id.to_string(), "name": "builder-1", "disk_bytes": 20 * gib },
                    "text": "no worker has 40 GiB of scratch disk; the closest, builder-1, has 20 GiB",
                }),
            ),
            (
                R::ArchMismatch {
                    arch: "aarch64".into(),
                    have: vec!["x86_64".into()],
                },
                json!({
                    "code": "arch_mismatch", "arch": "aarch64", "have": ["x86_64"],
                    "text": "no worker is arm64; the workers are amd64",
                }),
            ),
            (
                R::LabelMissing {
                    arch: None,
                    labels: vec!["arm64-large".into(), "ssd".into()],
                    nowhere: vec!["arm64-large".into()],
                    closest: Some((near(), vec!["arm64-large".into()])),
                },
                json!({
                    "code": "label_missing", "arch": null, "labels": ["arm64-large", "ssd"],
                    "nowhere": ["arm64-large"],
                    "closest": { "id": id.to_string(), "name": "builder-1", "lacks": ["arm64-large"] },
                    "text": "no worker has the label arm64-large",
                }),
            ),
            (
                R::LabelMissing {
                    arch: None,
                    labels: vec!["gpu".into(), "ssd".into()],
                    nowhere: vec![],
                    closest: Some((near(), vec!["ssd".into()])),
                },
                json!({
                    "code": "label_missing", "arch": null, "labels": ["gpu", "ssd"], "nowhere": [],
                    "closest": { "id": id.to_string(), "name": "builder-1", "lacks": ["ssd"] },
                    "text": "no worker has the labels gpu and ssd together; the closest, builder-1, lacks ssd",
                }),
            ),
            (
                R::LabelMissing {
                    arch: Some("aarch64".into()),
                    labels: vec!["egress".into()],
                    nowhere: vec!["egress".into()],
                    closest: None,
                },
                json!({
                    "code": "label_missing", "arch": "aarch64", "labels": ["egress"], "nowhere": ["egress"],
                    "closest": null,
                    "text": "no worker has the label egress (egress gives jobs the network)",
                }),
            ),
            (
                R::LabelMissing {
                    arch: Some("aarch64".into()),
                    labels: vec!["gpu".into()],
                    nowhere: vec![],
                    closest: None,
                },
                json!({
                    "code": "label_missing", "arch": "aarch64", "labels": ["gpu"], "nowhere": [], "closest": null,
                    "text": "no arm64 worker has the label gpu",
                }),
            ),
            (
                R::RuntimeMissing {
                    runtime: C::OS_LINUX.union(C::ISOLATION_MICROVM).0 as i64,
                    have: vec![container],
                },
                json!({
                    "code": "runtime_missing", "os": "linux", "isolation": "microvm", "docker": false,
                    "have": [{ "os": "linux", "isolation": ["container"] }],
                    "text": "no worker runs Linux in a microVM; there is Linux in a container",
                }),
            ),
            (
                R::RuntimeMissing {
                    runtime: C::OS_WINDOWS.union(C::ISOLATION_NATIVE).0 as i64,
                    have: vec![C::OS_WINDOWS.union(C::ISOLATION_MICROVM).0 as i64 | container],
                },
                json!({
                    "code": "runtime_missing", "os": "windows", "isolation": "native", "docker": false,
                    "have": [
                        { "os": "linux", "isolation": ["container", "microvm"] },
                        { "os": "windows", "isolation": ["microvm"] },
                    ],
                    "text": "no worker runs Windows without isolation; there is Linux in a container, Linux in a microVM and Windows in a microVM",
                }),
            ),
            (
                R::RuntimeMissing {
                    runtime: C::OS_WINDOWS.0 as i64,
                    have: vec![],
                },
                json!({
                    "code": "runtime_missing", "os": "windows", "isolation": null, "docker": false, "have": [],
                    "text": "no worker runs Windows",
                }),
            ),
            (
                R::WorkerOffline(Machines {
                    named: vec![near()],
                    more: 2,
                }),
                json!({
                    "code": "worker_offline", "more": 2,
                    "workers": [{ "id": id.to_string(), "name": "builder-1" }],
                    "text": "the workers that could run it are offline: builder-1 and 2 more",
                }),
            ),
            (
                R::Drain(Machines {
                    named: vec![near()],
                    more: 0,
                }),
                json!({
                    "code": "drain", "more": 0,
                    "workers": [{ "id": id.to_string(), "name": "builder-1" }],
                    "text": "the workers that could run it are draining: builder-1",
                }),
            ),
            (
                R::Policy("image unresolved"),
                json!({ "code": "policy", "detail": "image unresolved", "text": "its image is being looked up" }),
            ),
            (
                R::ResourceLock {
                    resource: "db/staging".into(),
                },
                json!({ "code": "resource_lock", "resource": "db/staging", "text": "another job is using db/staging" }),
            ),
        ] {
            assert_eq!(wait_reason_json(&reason), expected);
        }
        for (reason, code) in [
            (R::Dependency, "dependency"),
            (R::Approval, "approval"),
            (R::ConcurrencyLimit, "concurrency_limit"),
            (
                R::Bound(Bound::Cpu {
                    organization: false,
                    held: 8_000,
                    most: 8_040,
                }),
                "repository_bound",
            ),
            (
                R::Bound(Bound::Memory {
                    organization: true,
                    held: 1 << 30,
                    most: 1 << 31,
                }),
                "organization_bound",
            ),
            (R::OwnJobs, "own_jobs"),
            (R::FreeWorker, "free_worker"),
            (R::Capacity, "capacity"),
            (R::FairnessHold(First::Older), "fairness_hold"),
            (R::OwnFirst(First::PullRequest), "own_first"),
            (R::LocalityWait, "locality_wait"),
            (R::RunsAgain, "runs_again"),
            (R::Ready, "ready"),
        ] {
            let out = wait_reason_json(&reason);
            assert_eq!(out["code"], code);
            assert!(!out["text"].as_str().unwrap().is_empty());
        }
    }

    #[test]
    fn what_everybody_may_read_names_no_worker_and_nothing_a_worker_has() {
        let near = Machine {
            id: WorkerId::new(),
            name: "builder-1".into(),
        };
        for reason in [
            WaitReason::NoMatchingWorker {
                cpu_millis: 32_000,
                memory_bytes: 1 << 30,
                closest: Some((near.clone(), 8_000, 1 << 29)),
            },
            WaitReason::DiskShort {
                disk_bytes: 1 << 40,
                closest: Some((near.clone(), 1 << 39)),
            },
            WaitReason::ArchMismatch {
                arch: "arm64".into(),
                have: vec!["amd64".into()],
            },
            WaitReason::LabelMissing {
                arch: None,
                labels: vec!["a".into(), "b".into()],
                nowhere: vec![],
                closest: Some((near.clone(), vec!["b".into()])),
            },
            WaitReason::WorkerOffline(Machines {
                named: vec![near],
                more: 0,
            }),
        ] {
            let (all, public) = (reason.text(), reason.public_text());
            assert!(
                all.starts_with(&public) && all.len() > public.len(),
                "{all}"
            );
            assert!(!public.contains([';', ':']), "{public}");
        }
    }

    #[test]
    fn what_a_log_says_of_a_fault_is_for_who_may_read_logs() {
        use sentinel_core::{FailureClass, JobId, RepoId, RunId};
        use sentinel_store::dispatch::{Fault, QueuedJob};
        let row = QueuedJob {
            job: JobId::new(),
            name: "test".into(),
            run: RunId::new(),
            repo: RepoId::new(),
            age_ms: 1,
            reason: WaitReason::Ready,
            fault: Some(Fault {
                class: Some(FailureClass::Preparation),
                failure: Some(r#"{"message":"image pull"}"#.into()),
            }),
        };
        let class = "preparation";
        assert_eq!(
            crate::routes::queued_json(&row, true)["fault"],
            json!({ "failure_class": class, "failure": { "message": "image pull" } })
        );
        assert_eq!(
            crate::routes::queued_json(&row, false)["fault"],
            json!({ "failure_class": class, "failure": null })
        );
    }
}
