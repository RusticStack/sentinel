/** What the fake controller serves: one small company's day of runs, in the controller's own types. */
import type {
  GithubCheck,
  Approvals,
  Artifact,
  ArtifactDetail,
  AttemptCaches,
  AttemptSteps,
  Failure,
  FailureReason,
  Job,
  JobState,
  JobTimes,
  Me,
  Pipeline,
  Place,
  RepositorySummary,
  Run,
  RunHistogram,
  RunState,
  RunTimes,
  Tenant, Unstarted } from "../../src/api/types.ts";
import { type AccountWorld, accountWorld } from "./account.ts";
import { bulkLog, type FakeLog, GrowingLog } from "./log.ts";

const uuid = (n: number) => `019b4c7e-${String(n % 10_000).padStart(4, "0")}-7000-8000-${String(n * 7919).padStart(12, "0")}`;
export const runId = (n: number) => `run_${uuid(n)}`;
export const jobId = (n: number) => `job_${uuid(n)}`;
export const attemptId = (n: number) => `att_${uuid(n)}`;

export const LIVE = runId(1);
export const FAILED = runId(2);
export const PASSED = runId(3);
export const LIVE_ATTEMPT = attemptId(12);
export const FAILED_ATTEMPT = attemptId(22);
export const EARLIER_ATTEMPT = attemptId(29);
export const BULK_ATTEMPT = attemptId(31);
export const BULK_BYTES = 256 << 20;

/** What the world holds. `reads.ts` works out the rest of a run and its jobs. */
export type HeldJob = Omit<Job, "worker" | "usual_ms" | "failure" | "failure_pending">;
export type HeldRun = Omit<Run, "jobs" | "on_github" | keyof RunTimes> & Partial<RunTimes> & { jobs: HeldJob[] };

export interface World {
  me: Me;
  signedIn: boolean;
  /** Whether the reader may answer what waits for an approval. */
  answers: boolean;
  /** What an approval lets go, as the controller lists it for one run. */
  stakes: Pick<Approvals["approvals"][number], "secrets" | "inputs">;
  csrf: string;
  tenants: Tenant[];
  repositories: Record<string, { id: string; name: string }[]>;
  /** The feed is made of these, so whatever happens to a run shows in every place. */
  runs: Map<string, { run: HeldRun; version: number }>;
  /** By run, what other Apps say of its commit. */
  onGithub: Map<string, GithubCheck[]>;
  pipelines: Map<string, Pipeline>;
  artifacts: Map<string, ArtifactDetail[]>;
  steps: Map<string, AttemptSteps>;
  caches: Map<string, AttemptCaches>;
  failures: Map<string, Failure>;
  logs: Map<string, FakeLog>;
  /** By attempt, where the output says more than which step failed. */
  reasons: Map<string, FailureReason>;
  /** By run, where the usual time does not follow from the runs before it. `null` for a run that has none. */
  usual: Map<string, { run: number; jobs: Record<string, number> } | null>;
  /** By path, the files of every commit. */
  files: Map<string, string[]>;
  /** Attempts whose log is still being read for the reason. */
  unread: Set<string>;
  /** By repository, what came last and started nothing. */
  unstarted: Map<string, Unstarted>;
  /** Written out where the few runs of this world would give a poor picture. */
  summaries: RepositorySummary[] | null;
  histogram: RunHistogram["buckets"] | null;
  account: AccountWorld;
}

const NO_TIMES: JobTimes = { queued_ms: null, leased_ms: null, preparing_ms: null, running_ms: null, finalizing_ms: null, terminal_ms: null };

/** `marks`: seconds after `start` at which the job was queued, leased, running, finishing and done. */
export function job(n: number, name: string, state: JobState, start: number, marks: number[], extra: Partial<HeldJob> = {}): HeldJob {
  const at = (i: number) => (marks[i] === undefined ? null : start + marks[i] * 1000);
  const terminal = ["passed", "allowed_failure", "failed", "infra_failed", "timed_out", "canceled", "skipped"].includes(state);
  return {
    id: jobId(n),
    name,
    state,
    terminal,
    failure_class: null,
    skip_reason: state === "skipped" ? "dependency" : null,
    cancel_requested: false,
    attempt: marks.length > 1 ? attemptId(n) : null,
    log_state: marks.length > 1 ? (terminal ? "complete" : "pending") : null,
    fence: 1,
    attempt_number: 1,
    earlier: [],
    outputs: {},
    lock_wait: null,
    approval: null,
    timestamps: { ...NO_TIMES, queued_ms: at(0), leased_ms: at(1), preparing_ms: at(1), running_ms: at(2), finalizing_ms: at(3), terminal_ms: at(4) },
    ...extra,
  };
}

/** Puts a job behind the attempt it had, as a rerun does. */
export function again(job: HeldJob, started_by?: HeldJob["started_by"]) {
  const { attempt, attempt_number: number, state, failure_class, timestamps } = job;
  if (attempt && job.terminal) {
    const before = { attempt, number, state, failure_class, started_ms: timestamps.leased_ms!, finished_ms: timestamps.terminal_ms!, ...(job.started_by ? { started_by: job.started_by } : null) };
    Object.assign(job, { earlier: [before, ...job.earlier].slice(0, 20), attempt_number: number + 1 });
  }
  if (started_by) job.started_by = started_by;
  else delete job.started_by;
  job.fence++;
}

export const PLACES: Record<string, Place> = {
  repo_app: { tenant: "acme", name: "app" },
  repo_web: { tenant: "acme", name: "storefront-web" },
  repo_infra: { tenant: "acme", name: "infrastructure" },
  repo_dots: { tenant: "dana", name: "dotfiles" },
};

export type Origin = Pick<HeldRun, "trigger" | "ref" | "head_ref" | "pr" | "subject" | "author">;
export const push = (branch: string, subject: string, author: string): Origin => ({ trigger: "push", ref: `refs/heads/${branch}`, pr: null, subject, author });
export const pull = (pr: number, branch: string, subject: string, author: string): Origin => ({ trigger: "pull_request", ref: "refs/heads/main", head_ref: branch, pr, subject, author });
export const schedule: Origin = { trigger: "schedule", ref: "refs/heads/main", pr: null, subject: null, author: null };

export function run(n: number, repo: string, state: RunState, created: number, origin: Origin, jobs: HeldJob[], extra: Partial<HeldRun> = {}): HeldRun {
  const repository = PLACES[repo]!;
  return {
    id: runId(n),
    // Counted up, and the higher `n`, the older.
    number: 900 - n,
    tenant: repository.tenant === "acme" ? "ten_1" : "ten_2",
    repo,
    repository,
    web_page: { forge: "github", url: `https://github.com/${repository.tenant}/${repository.name}` },
    sha: sha(n),
    created_ms: created,
    cancel_requested: false,
    state,
    ...origin,
    pipeline: null,
    jobs,
    ...extra,
  };
}

export const onGithub = (app: string, name: string, conclusion: string | null, started_ms: number, took = 0, url: string | null = "https://github.com/acme/app/actions/runs/52440712353/job/162222790961"): GithubCheck => ({ name, app, status: conclusion ? "completed" : "queued", conclusion, started_ms, completed_ms: conclusion ? started_ms + took : null, url });

const sha = (n: number) => `${(n * 2654435761).toString(16).padStart(10, "0")}c41d7be09f35aa186e2dfb${String(n).padStart(8, "0")}`.slice(0, 40).padEnd(40, "0");

export const IMAGE = "docker.io/library/rust@sha256:5b1d5f1c0b3f0c4ad0e6c9c4d3f1b2a7988e7c5b4a3d2e1f0a9b8c7d6e5f4a3b";

const PLAN: Pipeline = {
  jobs: [
    { name: "lint", needs: [], image: IMAGE, cpu_millis: 2000, memory_bytes: 2 * 2 ** 30, steps: [{ id: "clippy", timeout_secs: 600 }] },
    {
      name: "test",
      needs: ["lint"],
      image: IMAGE,
      cpu_millis: 8000,
      memory_bytes: 8 * 2 ** 30,
      steps: [
        { id: "prepare", timeout_secs: 300 },
        { id: "unit tests", timeout_secs: 1800 },
        { id: "report", timeout_secs: 120 },
      ],
    },
    { name: "build", needs: ["lint"], image: IMAGE, cpu_millis: 8000, memory_bytes: 8 * 2 ** 30, steps: [{ id: "compile", timeout_secs: 1800 }] },
    { name: "deploy-to-staging-environment", needs: ["test", "build"], image: IMAGE, cpu_millis: 1000, memory_bytes: 2 ** 30, steps: [{ id: "ship", timeout_secs: 600 }] },
  ],
};

/** A run of the two usual jobs that went as its state says. Its test job's attempt is `attemptId(n * 10 + 1)`. */
export function usual(n: number, repo: string, state: RunState, created: number, origin: Origin, seconds = 60): HeldRun {
  const [test, lint] = [n * 10 + 1, n * 10 + 2];
  const linted = job(lint, "lint", "passed", created, [0, 2, 8, 39, 41]);
  const tested = (outcome: JobState, extra?: Partial<HeldJob>) => job(test, "test", outcome, created, [41, 43, 52, 52 + seconds, 54 + seconds], extra);
  const jobs: Partial<Record<RunState, HeldJob[]>> = {
    pending: [job(lint, "lint", "queued", created, [0]), job(test, "test", "blocked", created, [])],
    active: [linted, job(test, "test", "running", created, [41, 43, 52])],
    passed: [linted, tested("passed")],
    failed: [linted, tested("failed", { failure_class: "step_failed" })],
    allowed_failure: [linted, tested("allowed_failure")],
    infra_failed: [linted, tested("infra_failed", { failure_class: "worker_lost", log_state: "incomplete" })],
    timed_out: [linted, tested("timed_out", { failure_class: "timed_out" })],
    canceled: [linted, tested("canceled", { cancel_requested: true })],
    skipped: [job(lint, "lint", "skipped", created, []), job(test, "test", "skipped", created, [])],
  };
  return run(n, repo, state, created, origin, jobs[state]!, { cancel_requested: state === "canceled" });
}

function failure(attempt: string): Failure {
  return {
    schema: "sentinel.failure/1",
    attempt,
    run: FAILED,
    job: jobId(22),
    authoritative: { current_attempt: attempt === FAILED_ATTEMPT, job_state: "failed", failure_class: "step_failed" },
    failed_step: { index: 1, id: "unit tests", outcome: "failed", exit_code: 101, signal: null },
    reports: [
      {
        report: {
          diagnostics: [
            {
              severity: "failure",
              message: "assertion `left == right` failed: a retried delivery must not start a second run\n  left: 2\n right: 1",
              source: { path: "crates/intake/src/delivery.rs", line: 214 },
              test: { name: "delivery::tests::a_retry_starts_one_run" },
              evidence: [{ step_index: 1, start: { sequence: 24 } }],
            },
            { severity: "warning", message: "unused variable: `attempt`", source: { path: "crates/intake/src/queue.rs", line: 88 }, evidence: [] },
          ],
        },
      },
    ],
    tail: {
      frames: [
        { sequence: 24, step: 1, stream: "stdout", text: "test delivery::tests::a_retry_starts_one_run ... \u001b[31mFAILED\u001b[0m\n\nfailures:\n\n---- delivery::tests::a_retry_starts_one_run stdout ----\n" },
        { sequence: 25, step: 1, stream: "stderr", text: "thread 'delivery::tests::a_retry_starts_one_run' panicked at crates/intake/src/delivery.rs:214:9:\nassertion `left == right` failed: a retried delivery must not start a second run\n  left: 2\n right: 1\n" },
        { sequence: 26, step: 1, stream: "stdout", text: "\ntest result: FAILED. 211 passed; 1 failed; 0 ignored; finished in 41.07s\n" },
      ],
    },
    truncated: true,
    omitted_diagnostics: 0,
    log_complete: true,
    hint: null,
  };
}

function testLog(): GrowingLog {
  const log = new GrowingLog();
  log.add(0, "Fetching the toolchain\n").add(0, "\u001b[1mrustc 1.97.0\u001b[0m\n");
  for (let i = 1; i <= 20; i++) log.add(1, `test intake::case_${String(i).padStart(3, "0")} ... \u001b[32mok\u001b[0m\n`);
  log.add(1, "\u001b[33mwarning\u001b[0m: unused variable: `attempt`\n", "stderr");
  for (const { step, stream, text } of failure(FAILED_ATTEMPT).tail.frames) log.add(step, text!, stream as "stdout");
  return log.finish();
}

function artifact(n: number, name: string, job_name: string, created: number, files: ArtifactDetail["manifest"], extra: Partial<Artifact> = {}): ArtifactDetail {
  const bytes = files?.entries.reduce((sum, { len }) => sum + len, 0) ?? 0;
  return {
    id: `artf_${uuid(n)}`,
    origin: "job",
    run: FAILED,
    job: jobId(22),
    job_name,
    attempt: FAILED_ATTEMPT,
    name,
    state: "captured",
    manifest_version: 1,
    entries: files?.entries.length ?? 0,
    bytes,
    class: "report",
    charged_bytes: bytes,
    retain_until_ms: created + 30 * 86_400_000,
    pinned_ms: null,
    created_ms: created,
    failure: null,
    tenant: "acme",
    manifest: files,
    ...extra,
  };
}

/** What the test job of a usual run printed. */
function usualLog({ state }: Pick<HeldJob, "state">): GrowingLog {
  const log = new GrowingLog().add(0, "Fetching the toolchain\nrustc 1.97.0\n");
  for (let i = 1; i <= 8; i++) log.add(1, `test store::case_${String(i).padStart(3, "0")} ... ok\n`);
  if (state === "running") return log;
  if (state === "infra_failed") {
    log.overdue = true;
    return log.add(1, "test store::case_009 ... ");
  }
  if (state === "timed_out") log.lose(4).add(1, "test store::recovers_after_power_loss has been running for over 60 seconds\n");
  if (state === "failed" || state === "allowed_failure") log.add(1, "test store::case_009 ... FAILED\n").add(1, "error: test failed, to rerun pass `-p store`\n", "stderr");
  if (state === "passed") log.add(1, "\ntest result: ok. 9 passed; 0 failed\n").add(2, "Report stored\n");
  return log.finish();
}

/** Why a usual run's test job did not pass. */
function usualFailure({ id, attempt, state, failure_class }: HeldJob, run: string): Failure {
  const lost = state === "infra_failed";
  return {
    ...failure(attempt!),
    run,
    job: id,
    authoritative: { current_attempt: true, job_state: state, failure_class },
    failed_step: lost ? null : { index: 1, id: "unit tests", outcome: state === "timed_out" ? "timed_out" : "failed", exit_code: state === "failed" || state === "allowed_failure" ? 101 : null, signal: null },
    reports: [],
    tail: { frames: usualLog({ state }).frames.slice(-3).map(({ seq, ...frame }) => ({ sequence: seq, ...frame })) },
    truncated: false,
    log_complete: !lost,
  };
}

const digest = (n: number) => n.toString(16).padStart(64, "a3f7");
const file = (n: number, path: string, len: number, preview: "text" | "image" | null) => ({ path, digest: digest(n), len, mode: 0o644, preview });

type Records = Pick<World, "logs" | "steps" | "caches" | "failures">;
const settled = ({ steps }: Pick<World, "steps">, attempt: string, list: Extract<AttemptSteps, { present: true }>["steps"]) =>
  steps.set(attempt, { attempt, present: true, timings_ns: { steps: 1e9 }, image_present: true, guest_image: null, services_ended: [], oom_kills: 0, reuse: null, steps: list, finalizer: null, detail: null });
const cached = ({ caches }: Pick<World, "caches">, attempt: string, outcome: string, bytes: number) =>
  caches.set(attempt, { attempt, present: true, image_present: true, caches: [{ name: "cargo", outcome, bytes }] });
const LINTED = new GrowingLog().add(0, "    Checking intake v2.14.0\n    Finished `dev` profile in 31.88s\n").finish();

/** What the jobs of a usual run leave behind: logs, steps, caches, and why one failed. */
export function keep(to: Records, { id, jobs }: HeldRun): void {
  for (const each of jobs) {
    const { attempt, state, name } = each;
    if (!attempt) continue;
    if (name === "lint") {
      to.logs.set(attempt, LINTED);
      settled(to, attempt, [{ index: 0, id: "clippy", outcome: "passed", duration_ns: 31e9 }]);
      cached(to, attempt, "hit", 734 << 20);
      continue;
    }
    to.logs.set(attempt, usualLog(each));
    if (["failed", "allowed_failure", "timed_out", "infra_failed"].includes(state)) to.failures.set(attempt, usualFailure(each, id));
    // Whoever lost its worker has no record of its steps, and one that runs has none yet.
    if (state === "infra_failed" || state === "running") continue;
    const outcome = state === "allowed_failure" ? "failed" : state === "canceled" ? "signaled" : state === "timed_out" || state === "failed" ? state : "passed";
    settled(to, attempt, [
      { index: 0, id: "prepare", outcome: "passed", duration_ns: 3.1e9 },
      { index: 1, id: "unit tests", outcome, ...(outcome === "failed" ? { exit_code: 101 } : null), duration_ns: each.timestamps.finalizing_ms! * 1e6 - each.timestamps.running_ms! * 1e6 },
      { index: 2, id: "report", outcome: state === "passed" ? "passed" : "not_run" },
    ]);
    cached(to, attempt, "hit", 1.6 * 2 ** 30);
  }
}

export function world(now = Date.now()): World {
  const minute = 60_000;
  const liveStart = now - 95_000;
  const failedStart = now - 26 * minute;
  const passedStart = now - 3 * 60 * minute;

  const live = run(1, "repo_app", "active", liveStart, push("main", "Keep deliveries in order when GitHub sends them twice", "Dana Okafor"), [
    job(11, "lint", "passed", liveStart, [0, 2, 9, 41, 42]),
    job(12, "test", "running", liveStart, [42, 44, 55]),
    job(13, "build", "preparing", liveStart, [42, 71]),
    job(14, "deploy-to-staging-environment", "blocked", liveStart, []),
  ]);
  const failed = run(
    2,
    "repo_app",
    "failed",
    failedStart,
    pull(128, "retry-deliveries", "Retry deliveries without starting a second run", "rui"),
    [
      job(21, "lint", "passed", failedStart, [0, 1, 6, 38, 39]),
      job(22, "test", "failed", failedStart, [39, 40, 52, 118, 121], {
        failure_class: "step_failed",
        fence: 2,
        attempt_number: 2,
        started_by: { user_id: "usr_1", display_name: "Dana Okafor" },
        earlier: [{ attempt: EARLIER_ATTEMPT, number: 1, state: "failed", failure_class: "step_failed", started_ms: failedStart - 9 * 60_000, finished_ms: failedStart - 8 * 60_000 }],
      }),
      job(23, "build", "passed", failedStart, [39, 66, 74, 201, 204], { outputs: { image: "registry.example/app@sha256:41f0c2", version: "2.14.0-rc.3" } }),
      job(24, "deploy-to-staging-environment", "skipped", failedStart, []),
    ],
    { actor: { user_id: "usr_1", display_name: "Dana Okafor" } },
  );
  const passed = run(3, "repo_app", "passed", passedStart, push("main", "Read deliveries from the outbox in one transaction", "Mina Haddad"), [job(31, "test", "passed", passedStart, [0, 3, 14, 1290, 1296])]);

  const ago = (minutes: number) => now - minutes * minute;
  const work: [subject: string, author: string][] = [
    ["Say which pool a job waits for", "Rui Tavares"],
    ["Render <b>totals</b> & \"quotes\" as text", "Mina Haddad"],
    ["Bump the toolchain", "renovate[bot]"],
    ["Move the retention sweep out of the write transaction, bound it by rows and by time, and say in the log how far it came each time it stops", "Dana Okafor"],
  ];
  const others = [
    usual(4, "repo_web", "pending", ago(0.5), push("checkout/one-page-with-saved-addresses", "Check out on one page, with saved addresses", "Ines Carvalho")),
    usual(12, "repo_infra", "pending", ago(0.7), push("main", "Give the staging database a second replica", "Rui Tavares")),
    { ...usual(5, "repo_infra", "infra_failed", ago(41), schedule), pipeline: "nightly" },
    usual(6, "repo_web", "passed", ago(58), push("main", "Fix the total when a voucher covers all of it", "Ines Carvalho"), 412),
    usual(7, "repo_dots", "canceled", ago(72), push("wip", "wip", "Dana Okafor"), 9),
    usual(8, "repo_infra", "timed_out", ago(95), pull(77, "terraform-upgrade", "Upgrade Terraform", "rui"), 3600),
    usual(9, "repo_app", "passed", ago(312), pull(128, "retry-deliveries", "Retry deliveries without starting a second run", "rui")),
    usual(13, "repo_web", "allowed_failure", ago(340), push("main", "Try the next toolchain beside the current one", "Ines Carvalho"), 380),
    usual(10, "repo_web", "skipped", ago(1500), pull(41, "docs", "Describe the release process", "mina-h")),
    ...Array.from({ length: 24 }, (_, i) => usual(40 + i, "repo_app", i % 7 === 3 ? "failed" : "passed", ago(2000 + i * 180), push("main", ...work[i % 4]!), 40 + i)),
  ];

  const steps = new Map<string, AttemptSteps>();
  settled({ steps }, attemptId(11), [{ index: 0, id: "clippy", outcome: "passed", duration_ns: 32e9 }]);
  settled({ steps }, attemptId(21), [{ index: 0, id: "clippy", outcome: "passed", duration_ns: 32e9 }]);
  settled({ steps }, attemptId(23), [{ index: 0, id: "compile", outcome: "passed", duration_ns: 127e9 }]);
  for (const attempt of [FAILED_ATTEMPT, EARLIER_ATTEMPT]) {
    settled({ steps }, attempt, [
      { index: 0, id: "prepare", outcome: "passed", duration_ns: 3.2e9 },
      { index: 1, id: "unit tests", outcome: "failed", exit_code: 101, duration_ns: 62.4e9 },
      { index: 2, id: "report", outcome: "not_run" },
    ]);
  }
  settled({ steps }, BULK_ATTEMPT, [
    { index: 0, id: "prepare", outcome: "passed", duration_ns: 4e9 },
    { index: 1, id: "unit tests", outcome: "passed", duration_ns: 1260e9 },
  ]);

  const caches = new Map<string, AttemptCaches>();
  cached({ caches }, attemptId(21), "hit", 734 << 20);
  cached({ caches }, FAILED_ATTEMPT, "hit", 1.6 * 2 ** 30);
  cached({ caches }, attemptId(23), "miss", 0);
  cached({ caches }, attemptId(11), "hit", 734 << 20);

  const failures = new Map([
    [FAILED_ATTEMPT, failure(FAILED_ATTEMPT)],
    [EARLIER_ATTEMPT, failure(EARLIER_ATTEMPT)],
  ]);

  const growing = new GrowingLog().add(0, "Fetching the toolchain\n");
  for (let i = 1; i <= 30; i++) growing.add(1, `test intake::case_${String(i).padStart(3, "0")} ... ok\n`);

  const logs = new Map<string, FakeLog>([
    [attemptId(11), LINTED],
    [attemptId(21), LINTED],
    [attemptId(23), LINTED],
    [LIVE_ATTEMPT, growing],
    [FAILED_ATTEMPT, testLog()],
    [EARLIER_ATTEMPT, testLog()],
    [BULK_ATTEMPT, bulkLog(BULK_BYTES)],
  ]);

  for (const each of others) keep({ logs, steps, caches, failures }, each);
  // The oldest runs outlive their logs.
  for (const { jobs } of others.slice(-4)) for (const { attempt } of jobs) logs.set(attempt!, Object.assign(new GrowingLog().finish(), { expired_ms: now - 3 * 86_400_000 }));

  const excerpt = Array.from({ length: 240 }, (_, i) => (i % 9 === 8 ? "" : `    let step_${i + 1} = intake.advance(${i + 1}).await?;`));
  excerpt.splice(
    209,
    7,
    "    let first = intake.accept(&event).await?;",
    "    clock.advance(retry.next_delay(&mut rng));",
    "    let again = intake.accept(&event).await?;",
    "",
    "    assert_eq!(store.runs_for(&event.id).len(), 1,",
    '        "a retried delivery must not start a second run");',
    "    Ok(())",
  );
  const known = (attempt: string): [string, FailureReason] => [
    attempt,
    {
      attempt,
      kind: "values",
      step: { index: 1, id: "unit tests", outcome: "failed", exit_code: 101, signal: null },
      message: "assertion `left == right` failed: a retried delivery must not start a second run",
      test: "delivery::tests::a_retry_starts_one_run",
      path: "crates/intake/src/delivery.rs",
      line: 214,
      values: [
        { label: "left", value: "2" },
        { label: "right", value: "1" },
      ],
      log_seq: 25,
      log_line: 30,
      end_line: 34,
      hint: null,
      group: "9f3c1a0be2d44c17",
    },
  ];

  return {
    reasons: new Map([known(FAILED_ATTEMPT), known(EARLIER_ATTEMPT)]),
    usual: new Map([
      [LIVE, { run: 160_000, jobs: { lint: 40_000, test: 60_000, build: 90_000, "deploy-to-staging-environment": 20_000 } }],
      [FAILED, { run: 170_000, jobs: { lint: 38_000, test: 74_000, build: 118_000, "deploy-to-staging-environment": 21_000 } }],
    ]),
    files: new Map([["crates/intake/src/delivery.rs", excerpt]]),
    unread: new Set(),
    unstarted: new Map(),
    summaries: null,
    histogram: null,
    account: accountWorld(now),
    me: {
      user: "usr_1",
      username: "dana",
      display_name: "dana",
      email: "dana@example.test",
      email_verified: true,
      super_admin: false,
      via: "session",
      tenant: null,
      repo: null,
      scopes: ["runs:read", "logs:read", "artifacts:read"],
      grant: null,
      expires_ms: now + 86_400_000,
      stepped_up: false,
      mfa: false,
    },
    signedIn: true,
    answers: true,
    stakes: { secrets: [], inputs: [] },
    csrf: "fake-csrf",
    tenants: [
      { slug: "acme", role: "operator", kind: "organization", membership: "app" },
      { slug: "dana", role: "admin", kind: "personal", membership: "app" },
    ],
    repositories: {
      acme: [
        { id: "repo_app", name: "app" },
        { id: "repo_web", name: "storefront-web" },
        { id: "repo_infra", name: "infrastructure" },
      ],
      dana: [{ id: "repo_dots", name: "dotfiles" }],
    },
    runs: new Map([live, failed, passed, ...others].map((value) => [value.id, { run: value, version: 1 }])),
    pipelines: new Map([
      ...others.map(({ id }): [string, Pipeline] => [id, { jobs: PLAN.jobs.slice(0, 2) }]),
      [runId(4), { jobs: [{ ...PLAN.jobs[0]!, cpu_millis: 32_000, memory_bytes: 16 * 2 ** 30 }, PLAN.jobs[1]!, { ...PLAN.jobs[1]!, name: "end-to-end", needs: ["test"] }] }],
      [LIVE, PLAN],
      [FAILED, PLAN],
      [PASSED, { jobs: [{ ...PLAN.jobs[1]!, needs: [] }] }],
    ]),
    onGithub: new Map([
      [
        FAILED,
        [
          onGithub("CodeRabbit", "review", "neutral", failedStart, 95_000, null),
          onGithub("GitHub Actions", "check (windows-2025)", null, failedStart),
          onGithub("GitHub Actions", "notarize (macos-15)", null, now - 48 * 60 * minute),
          onGithub("GitHub Actions", "publish / sign the installer", "action_required", failedStart, 2_000),
          onGithub("GitHub Actions", "test (macos-15)", "success", failedStart, 312_000),
          onGithub("GitHub Actions", "test (windows-2025)", "failure", failedStart, 441_000),
        ],
      ],
    ]),
    artifacts: new Map([
      [LIVE, []],
      [PASSED, []],
      [
        FAILED,
        [
          artifact(51, "test-report", "test", failedStart + 121_000, {
            version: 1,
            digest: digest(1),
            payload_len: 48_211,
            entries: [
              file(2, "junit/intake.xml", 41_872, "text"),
              file(3, "junit/store.xml", 6_120, "text"),
              file(4, "coverage/graph.svg", 219, null),
              file(5, "summary.txt", 0x100, "text"),
            ],
          }),
          artifact(52, "release-binaries", "build", failedStart + 204_000, undefined, { state: "failed", failure: "quota_exceeded" }),
        ],
      ],
    ]),
    steps,
    caches,
    failures,
    logs,
  };
}
