//! Durations are monotonic nanoseconds on the worker; absent means not measured, never zero.

use serde::{Deserialize, Serialize};

/// The leading byte of an encoded [`AttemptSummary`]; a reader refuses every value but this and the next two.
pub const SUMMARY_FORMAT: u8 = 1;
/// Followed by [`AttemptSummary::oom_kills`] and [`AttemptSummary::machine_lost`]. Written only where one of them says
/// something, so that a controller that does not know it loses the details of those attempts alone.
const SUMMARY_FORMAT_KILLS: u8 = 2;
/// The same, and then [`AttemptSummary::settle_phases`]. Only a controller writes it, for what it stores. A reader passes over
/// what follows, so that the next measurement appended here leaves the details readable after a way back to this release.
const SUMMARY_FORMAT_PHASES: u8 = 3;
/// The outputs one attempt may report: the job's own declared outputs, bounded by the schema.
pub const MAX_OUTPUT_RECORDS: usize = 8;
/// The bytes one output name and value may take in the record.
pub const MAX_OUTPUT_RECORD_BYTES: usize = 1088;
/// The bytes a finalizer's annotation may hold; it never carries what the finalizer printed.
pub const MAX_ANNOTATION_BYTES: usize = 200;
pub const MAX_SUMMARY_BYTES: usize = 32 * 1024;
// Must fit one control frame; receivers drop a summary the store column cannot hold, never fail the job.
const _: () = assert!(MAX_SUMMARY_BYTES < crate::limits::MAX_CONTROL_MESSAGE_BYTES);
pub const MAX_STEP_RECORDS: usize = 256;
pub const MAX_CACHE_RECORDS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepOutcome {
    Passed,
    Skipped,
    /// A negative code is no exit code: the worker ended or refused the step and says why in the summary's `detail`.
    Failed {
        code: i32,
    },
    Signaled {
        signal: i32,
    },
    OutOfMemory,
    TimedOut,
    Runtime,
    NotRun,
}

impl StepOutcome {
    pub const fn is_failure(self) -> bool {
        !matches!(self, Self::Passed | Self::Skipped | Self::NotRun)
    }

    /// The code the step's own process failed with.
    pub const fn exit_code(self) -> Option<i32> {
        match self {
            Self::Failed { code: code @ 0.. } => Some(code),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    pub index: u32,
    pub id: String,
    /// How the step ended, also when that was allowed.
    pub outcome: StepOutcome,
    /// The step failed, the pipeline allows it to, and the job went on.
    pub allowed: bool,
    pub duration_ns: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckoutRoute {
    Direct,
    Mirror,
    MirrorFallback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheRecord {
    pub name: String,
    pub class: u8,
    pub outcome: String,
    pub lookup_ns: Option<u64>,
    pub lock_wait_ns: Option<u64>,
    pub clone_ns: Option<u64>,
    pub first_touch_ns: Option<u64>,
    pub files: u64,
    pub bytes: u64,
    pub copied_bytes: u64,
    pub reflink: bool,
    pub commit_ns: Option<u64>,
    pub staged_bytes: Option<u64>,
    pub reused_bytes: Option<u64>,
    pub dirty_bytes: Option<u64>,
    pub publish: Option<String>,
    pub costly_hit: bool,
    /// What a hydration from the controller's store cost on the wire: monotonic time of the
    /// transfer, absent when no transfer ran — a local hit leaves it `None`.
    pub remote_ns: Option<u64>,
    /// The bytes a hydration delivered: `0` when none, and never counting a resumed prefix.
    pub remote_bytes: u64,
    /// The offset a hydration resumed at: absent for a cold transfer and for no transfer at all.
    pub remote_from: Option<u64>,
}

/// What a job's bounded finalizer did. It never decides the verdict: the attempt's outcome is the steps' outcome
/// whatever this says, and a deployment reads it as an annotation on the record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizerRecord {
    pub outcome: StepOutcome,
    pub duration_ns: Option<u64>,
    /// One line naming what happened, built from exit statuses and bounds only: never what it printed.
    pub annotation: String,
}

/// The guest image a microVM attempt ran: the digest its root file system was built from and checked against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestImageRecord {
    /// The pinned `sha256:` digest, the one the controller offered the job.
    pub digest: String,
    /// Apparent size of the read-only root file system, in bytes.
    pub rootfs_bytes: u64,
    /// Whether this attempt built the root file system; false when a cached one was reused.
    pub built: bool,
    /// Monotonic time spent building it; absent when it was reused.
    pub build_ns: Option<u64>,
}

/// A task result served from the worker's local store instead of running the job: what it was reused from.
/// The steps of such an attempt are empty, because none of them ran.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReuseRecord {
    /// The cache entry the result was restored from: the job name it was sealed under.
    pub entry: String,
    /// The rendered reuse key, lower-case hex: the digest of every declared input.
    pub key: String,
    /// The sealed generation directory name, `gen-<unix_ms>-<rand>`.
    pub generation: String,
    /// When that generation was sealed, in wall-clock milliseconds: provenance only.
    pub sealed_ms: u64,
    pub files: u64,
    pub bytes: u64,
    /// Restoring the output trees cost this much monotonic time before finalization began.
    pub restore_ns: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptSummary {
    pub checkout_ns: Option<u64>,
    pub checkout_fetch_ns: Option<u64>,
    pub checkout_materialize_ns: Option<u64>,
    pub checkout_route: Option<CheckoutRoute>,
    pub image_pull_ns: Option<u64>,
    pub image_present: Option<bool>,
    pub container_start_ns: Option<u64>,
    /// How long the prepared job still waited for its services; absent for a job without any.
    pub services_ns: Option<u64>,
    /// The services that had ended by themselves when the last step was over, by name.
    pub services_ended: Vec<String>,
    pub steps_ns: Option<u64>,
    /// From the last step to the verdict.
    pub finalize_ns: Option<u64>,
    /// From the verdict until the worker was done with the attempt; absent until it said so.
    pub settle_ns: Option<u64>,
    pub steps: Vec<StepRecord>,
    pub caches: Vec<CacheRecord>,
    /// Present for microVM attempts only.
    pub guest_image: Option<GuestImageRecord>,
    /// Whether the job could reach the network; absent from an attempt that ended before that was decided.
    pub network: Option<bool>,
    pub detail: String,
    /// The job's declared outputs, by name, in declaration order. Plain text: they are public within
    /// the tenant the attempt belongs to.
    pub outputs: Vec<(String, String)>,
    /// What the job's finalizer did, when the job declares one.
    pub finalizer: Option<FinalizerRecord>,
    /// Present when this attempt served a task result instead of running the job.
    pub reuse: Option<ReuseRecord>,
    /// How many processes of the job the kernel killed for lack of memory, whatever became of their steps.
    #[serde(skip)]
    pub oom_kills: u32,
    /// The virtual machine around the steps was ended from outside while they ran. A job cannot bring this about by what
    /// it writes or how it exits.
    #[serde(skip)]
    pub machine_lost: bool,
    #[serde(skip)]
    pub settle_phases: SettlePhases,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SummaryError {
    Encode,
    Decode,
    TooLarge,
}

/// What the time after the verdict went to, in this order. What is absent was not done.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlePhases {
    /// Ending the services of a job with caches.
    pub services_ns: Option<u64>,
    /// Telling which sources the job changed.
    pub sources_ns: Option<u64>,
    /// Copying caches and results out of the microVM.
    pub copy_out_ns: Option<u64>,
    /// Ending the microVM after that.
    pub halt_ns: Option<u64>,
    /// Storing caches and results; each cache's own part is its `commit_ns`.
    pub store_ns: Option<u64>,
    /// Removing the sandbox and its services.
    pub remove_sandbox_ns: Option<u64>,
    pub remove_workspace_ns: Option<u64>,
}

/// What a worker learned about an attempt after its verdict, while it put away what the job left. It never says
/// anything about the outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settlement {
    /// The summary's cache records again, now with what publishing each cache came to.
    pub caches: Vec<CacheRecord>,
    pub settle_ns: Option<u64>,
    /// Follows the rest. A controller that does not know it reads the rest and passes over it, as this one does with what a
    /// later worker appends.
    #[serde(skip)]
    pub phases: SettlePhases,
}

impl Settlement {
    pub fn encode(&self) -> Result<Vec<u8>, SummaryError> {
        if self.caches.len() > MAX_CACHE_RECORDS {
            return Err(SummaryError::TooLarge);
        }
        let out = postcard::to_allocvec(self).map_err(|_| SummaryError::Encode)?;
        let out = postcard::to_extend(&self.phases, out).map_err(|_| SummaryError::Encode)?;
        if out.len() > MAX_SUMMARY_BYTES {
            return Err(SummaryError::TooLarge);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SummaryError> {
        if bytes.len() > MAX_SUMMARY_BYTES {
            return Err(SummaryError::TooLarge);
        }
        let (mut settlement, rest) =
            postcard::take_from_bytes::<Self>(bytes).map_err(|_| SummaryError::Decode)?;
        // An older worker ends here.
        if !rest.is_empty() {
            settlement.phases = postcard::from_bytes(rest).map_err(|_| SummaryError::Decode)?;
        }
        if settlement.caches.len() > MAX_CACHE_RECORDS {
            return Err(SummaryError::TooLarge);
        }
        Ok(settlement)
    }
}

impl AttemptSummary {
    /// The step to blame for how the attempt ended. An allowed failure is to blame only for an attempt that did not
    /// fail otherwise (`failed`).
    pub fn failed_step(&self, failed: bool) -> Option<&StepRecord> {
        let mut steps = self.steps.iter().filter(|step| step.outcome.is_failure());
        let blamed = steps.clone().find(|step| !step.allowed);
        blamed.or_else(|| steps.next().filter(|_| !failed))
    }

    pub fn settle(&mut self, settlement: Settlement) {
        self.caches = settlement.caches;
        self.settle_ns = settlement.settle_ns;
        self.settle_phases = settlement.phases;
    }

    pub fn encode(&self) -> Result<Vec<u8>, SummaryError> {
        if self.steps.len() > MAX_STEP_RECORDS
            || self.caches.len() > MAX_CACHE_RECORDS
            || self.outputs.len() > MAX_OUTPUT_RECORDS
            || self
                .outputs
                .iter()
                .any(|(name, value)| name.len() + value.len() > MAX_OUTPUT_RECORD_BYTES)
            || self
                .finalizer
                .as_ref()
                .is_some_and(|f| f.annotation.len() > MAX_ANNOTATION_BYTES)
        {
            return Err(SummaryError::TooLarge);
        }
        let phases = (self.settle_phases != SettlePhases::default()).then_some(self.settle_phases);
        let (format, more) = match (self.oom_kills, self.machine_lost) {
            more if phases.is_some() => (SUMMARY_FORMAT_PHASES, Some(more)),
            (0, false) => (SUMMARY_FORMAT, None),
            more => (SUMMARY_FORMAT_KILLS, Some(more)),
        };
        let mut out = postcard::to_extend(self, vec![format]).map_err(|_| SummaryError::Encode)?;
        if let Some(more) = more {
            out = postcard::to_extend(&more, out).map_err(|_| SummaryError::Encode)?;
        }
        if let Some(phases) = phases {
            out = postcard::to_extend(&phases, out).map_err(|_| SummaryError::Encode)?;
        }
        if out.len() > MAX_SUMMARY_BYTES {
            return Err(SummaryError::TooLarge);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SummaryError> {
        if bytes.len() > MAX_SUMMARY_BYTES {
            return Err(SummaryError::TooLarge);
        }
        let Some((&format @ (SUMMARY_FORMAT | SUMMARY_FORMAT_KILLS | SUMMARY_FORMAT_PHASES), body)) =
            bytes.split_first()
        else {
            return Err(SummaryError::Decode);
        };
        let (mut summary, mut rest) =
            postcard::take_from_bytes::<AttemptSummary>(body).map_err(|_| SummaryError::Decode)?;
        if format != SUMMARY_FORMAT {
            ((summary.oom_kills, summary.machine_lost), rest) =
                postcard::take_from_bytes(rest).map_err(|_| SummaryError::Decode)?;
        }
        if format == SUMMARY_FORMAT_PHASES {
            summary.settle_phases = postcard::from_bytes(rest).map_err(|_| SummaryError::Decode)?;
        } else if !rest.is_empty() {
            return Err(SummaryError::Decode);
        }
        // Encode refuses a summary past these bounds, so a blob that decodes past them did not come from
        // this protocol. A reader stops there instead of carrying records the writer may never produce.
        if summary.steps.len() > MAX_STEP_RECORDS
            || summary.caches.len() > MAX_CACHE_RECORDS
            || summary.outputs.len() > MAX_OUTPUT_RECORDS
        {
            return Err(SummaryError::TooLarge);
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_cache_record() -> CacheRecord {
        CacheRecord {
            name: "deps".into(),
            class: 1,
            outcome: "hit".into(),
            lookup_ns: Some(10),
            lock_wait_ns: Some(11),
            clone_ns: Some(12),
            first_touch_ns: Some(13),
            files: 40,
            bytes: 900,
            copied_bytes: 0,
            reflink: true,
            commit_ns: Some(20),
            staged_bytes: Some(950),
            reused_bytes: Some(800),
            dirty_bytes: Some(150),
            publish: Some("sealed".into()),
            costly_hit: false,
            remote_ns: Some(31),
            remote_bytes: 2_048,
            remote_from: Some(512),
        }
    }

    #[test]
    fn round_trips_and_refuses_other_formats() {
        let summary = AttemptSummary {
            checkout_ns: Some(1),
            checkout_fetch_ns: Some(7),
            checkout_materialize_ns: Some(9),
            checkout_route: Some(CheckoutRoute::Mirror),
            image_pull_ns: None,
            image_present: Some(true),
            container_start_ns: Some(3),
            services_ns: Some(6),
            services_ended: vec!["cache".into()],
            steps_ns: Some(4),
            finalize_ns: Some(5),
            settle_ns: Some(6),
            steps: vec![
                StepRecord {
                    index: 0,
                    id: "build".into(),
                    outcome: StepOutcome::Passed,
                    allowed: false,
                    duration_ns: Some(7),
                },
                StepRecord {
                    index: 1,
                    id: "test".into(),
                    outcome: StepOutcome::Failed { code: 3 },
                    allowed: false,
                    duration_ns: Some(8),
                },
                StepRecord {
                    index: 2,
                    id: "deploy".into(),
                    outcome: StepOutcome::NotRun,
                    allowed: false,
                    duration_ns: None,
                },
            ],
            caches: vec![
                full_cache_record(),
                CacheRecord {
                    name: "cc".into(),
                    class: 2,
                    outcome: "wrong_key".into(),
                    publish: Some("unchanged".into()),
                    ..full_cache_record()
                },
            ],
            guest_image: Some(GuestImageRecord {
                digest: format!("sha256:{}", "ab".repeat(32)),
                rootfs_bytes: 123_456_789,
                built: true,
                build_ns: Some(9_000_000_000),
            }),
            network: Some(false),
            detail: "step 1 exited with 3".into(),
            outputs: vec![
                ("version".into(), "1.4.0".into()),
                ("channel".into(), "stable".into()),
            ],
            finalizer: Some(FinalizerRecord {
                outcome: StepOutcome::Failed { code: 2 },
                duration_ns: Some(11),
                annotation: "finalizer exited with 2".into(),
            }),
            reuse: Some(ReuseRecord {
                entry: "test".into(),
                key: "ab".repeat(32),
                generation: "gen-1700000000000-0a1b2c3d".into(),
                sealed_ms: 1_700_000_000_000,
                files: 12,
                bytes: 4_096,
                restore_ns: Some(1_500_000),
            }),
            oom_kills: 0,
            machine_lost: false,
            settle_phases: SettlePhases::default(),
        };
        let bytes = summary.encode().unwrap();
        assert_eq!(bytes[0], SUMMARY_FORMAT);
        assert_eq!(AttemptSummary::decode(&bytes).unwrap(), summary);
        assert_eq!(
            AttemptSummary::decode(&[&[SUMMARY_FORMAT_PHASES + 1], &bytes[1..]].concat()),
            Err(SummaryError::Decode)
        );
        assert_eq!(
            AttemptSummary::decode(&bytes[..bytes.len() - 1]),
            Err(SummaryError::Decode)
        );
        assert_eq!(
            AttemptSummary::decode(&[&bytes[..], &[0]].concat()),
            Err(SummaryError::Decode)
        );
        assert_eq!(AttemptSummary::decode(&[]), Err(SummaryError::Decode));
        let too_many = AttemptSummary {
            steps: vec![
                StepRecord {
                    index: 0,
                    id: String::new(),
                    outcome: StepOutcome::NotRun,
                    allowed: false,
                    duration_ns: None,
                };
                MAX_STEP_RECORDS + 1
            ],
            ..AttemptSummary::default()
        };
        assert_eq!(too_many.encode(), Err(SummaryError::TooLarge));
        let too_many_caches = AttemptSummary {
            caches: vec![full_cache_record(); MAX_CACHE_RECORDS + 1],
            ..AttemptSummary::default()
        };
        assert_eq!(too_many_caches.encode(), Err(SummaryError::TooLarge));
        let full = AttemptSummary {
            steps: vec![
                StepRecord {
                    index: 0,
                    id: "s".repeat(64),
                    outcome: StepOutcome::NotRun,
                    allowed: false,
                    duration_ns: None,
                };
                MAX_STEP_RECORDS
            ],
            caches: vec![full_cache_record(); MAX_CACHE_RECORDS],
            detail: "d".repeat(500),
            ..AttemptSummary::default()
        };
        assert!(full.encode().unwrap().len() <= MAX_SUMMARY_BYTES);
    }

    #[test]
    fn kills_and_a_lost_machine_are_a_second_format_and_none_are_the_first() {
        let mut summary = AttemptSummary {
            detail: "x".into(),
            ..AttemptSummary::default()
        };
        let first = summary.encode().unwrap();
        assert_eq!(first[0], 1);
        summary.oom_kills = 300;
        let second = summary.encode().unwrap();
        assert_eq!(second[0], 2);
        assert_eq!(second[1..first.len()], first[1..]);
        assert_eq!(AttemptSummary::decode(&second).as_ref(), Ok(&summary));
        (summary.oom_kills, summary.machine_lost) = (0, true);
        let lost = summary.encode().unwrap();
        assert_eq!(lost[0], 2);
        assert_eq!(AttemptSummary::decode(&lost), Ok(summary));
        assert_eq!(
            AttemptSummary::decode(&second[..second.len() - 1]),
            Err(SummaryError::Decode)
        );
        assert_eq!(
            AttemptSummary::decode(&[&second[..], &[0]].concat()),
            Err(SummaryError::Decode)
        );
    }

    #[test]
    fn the_phases_of_a_settlement_are_read_with_and_without_them() {
        let phases = SettlePhases {
            store_ns: Some(300),
            remove_workspace_ns: Some(0),
            ..SettlePhases::default()
        };
        let told = Settlement {
            caches: vec![full_cache_record()],
            settle_ns: Some(400),
            phases,
        };
        let bytes = told.encode().unwrap();
        assert_eq!(Settlement::decode(&bytes).as_ref(), Ok(&told));
        // As a controller that does not know the phases reads it.
        let plain = Settlement {
            phases: SettlePhases::default(),
            ..told.clone()
        };
        assert_eq!(
            postcard::from_bytes::<Settlement>(&bytes).as_ref(),
            Ok(&plain)
        );
        // As a worker that does not know them writes it.
        let old = postcard::to_allocvec(&plain).unwrap();
        assert_eq!(Settlement::decode(&old), Ok(plain));
        assert_eq!(
            Settlement::decode(&bytes[..bytes.len() - 1]),
            Err(SummaryError::Decode)
        );
        // As a later worker writes it.
        assert_eq!(
            Settlement::decode(&[&bytes[..], &[1, 9]].concat()),
            Ok(told.clone())
        );

        let mut summary = AttemptSummary {
            oom_kills: 2,
            ..AttemptSummary::default()
        };
        summary.settle(told);
        let stored = summary.encode().unwrap();
        assert_eq!(stored[0], 3);
        assert_eq!(
            AttemptSummary::decode(&[&stored[..], &[1, 9]].concat()).as_ref(),
            Ok(&summary)
        );
        assert_eq!(AttemptSummary::decode(&stored), Ok(summary));
        assert_eq!(
            AttemptSummary::decode(&stored[..stored.len() - 1]),
            Err(SummaryError::Decode)
        );
    }

    #[test]
    fn a_blob_past_the_record_envelope_is_refused_by_its_reader() {
        let steps = |count: usize| -> Vec<StepRecord> {
            (0..count)
                .map(|index| StepRecord {
                    index: index as u32,
                    id: String::new(),
                    outcome: StepOutcome::NotRun,
                    allowed: false,
                    duration_ns: None,
                })
                .collect()
        };
        let over = AttemptSummary {
            steps: steps(MAX_STEP_RECORDS + 1),
            ..AttemptSummary::default()
        };
        // Written by hand: `encode` refuses what the reader must also refuse.
        let mut bytes = vec![SUMMARY_FORMAT];
        bytes.extend(postcard::to_allocvec(&over).unwrap());
        assert!(bytes.len() <= MAX_SUMMARY_BYTES, "{} bytes", bytes.len());
        assert_eq!(AttemptSummary::decode(&bytes), Err(SummaryError::TooLarge));

        let over = AttemptSummary {
            caches: vec![full_cache_record(); MAX_CACHE_RECORDS + 1],
            ..AttemptSummary::default()
        };
        let mut bytes = vec![SUMMARY_FORMAT];
        bytes.extend(postcard::to_allocvec(&over).unwrap());
        assert!(bytes.len() <= MAX_SUMMARY_BYTES);
        assert_eq!(AttemptSummary::decode(&bytes), Err(SummaryError::TooLarge));

        let full = AttemptSummary {
            steps: steps(MAX_STEP_RECORDS),
            caches: vec![full_cache_record(); MAX_CACHE_RECORDS],
            ..AttemptSummary::default()
        };
        assert_eq!(AttemptSummary::decode(&full.encode().unwrap()), Ok(full));
    }
}
