/**
 * The controller's JSON as it is on the wire. Written by hand from the Rust handlers; `test/contract` fetches every
 * shape here from a real controller and has the compiler check it in both directions, so a renamed, missing or new
 * field fails a test instead of a page.
 */

export type * from "./types-account.ts";

export type RunId = string;
export type JobId = string;
export type AttemptId = string;

export interface ApiErrorBody {
  code: string;
  message: string;
  details?: {
    retry_after_ms?: number;
    scope?: string;
    /** The change needs a recent proof of who is asking; `withStepUp` asks for it. */
    step_up?: boolean;
    /** Which refusal this is, where one status has several. The message is for people and may change. */
    reason?: string;
    [key: string]: unknown;
  };
}

export interface Me {
  user: string;
  username: string | null;
  /** What others in the organizations see. */
  display_name: string;
  email: string | null;
  email_verified: boolean;
  super_admin: boolean;
  via: "bearer" | "session" | "oauth";
  tenant: string | null;
  repo: string | null;
  scopes: string[];
  grant: string | null;
  expires_ms: number | null;
  stepped_up: boolean;
  mfa: boolean;
  /** What a browser session must send with every change. Absent for other credentials and for older sessions. */
  csrf?: string;
  /** Where in the controller's changes this answer stands: what follows it is new to a page that reads this first. */
  changes?: string;
}

export interface Tenant {
  slug: string;
  role: "reader" | "operator" | "admin";
  kind: "personal" | "organization";
  membership: "app" | "github";
}

export interface Tenants {
  tenants: Tenant[];
  super_admin: boolean;
}

export interface Health {
  ok: boolean;
  github_sign_in: boolean;
}

export interface Repository {
  id: string;
  name: string;
}

export interface Repositories {
  repos: Repository[];
  /** Pass back as `after` for the next page. */
  next: string | null;
}

/** `allowed_failure`: something failed that the pipeline allows to fail. It holds nothing up and is never shown as passed. */
export type Outcome = "passed" | "allowed_failure" | "failed" | "infra_failed" | "timed_out" | "canceled" | "skipped";
export type RunState = "pending" | "active" | Outcome;
export type JobState =
  | "blocked"
  | "queued"
  | "offered"
  | "leased"
  | "preparing"
  | "running"
  | "finalizing"
  | Outcome;

/** A repository by the names people know it by. */
export interface Place {
  tenant: string;
  name: string;
}

/**
 * A job in a list of runs: name, state, and when it could start, got a worker, began its first step and ended, in
 * milliseconds since the run's `queued_ms`. Null: that has not happened, or it was in an earlier round.
 */
export type JobShape = [name: string, state: JobState, ready: number | null, start: number | null, work: number | null, end: number | null];

/** The reason an attempt failed, as far as its output says. */
export interface FailureReason {
  attempt: AttemptId;
  /** `output`: no report was recognised, and only the step and its place in the log are known. */
  kind: "values" | "message" | "output";
  /** Null when the worker or the setup failed instead of a step. */
  step: { index: number; id: string; outcome: StepOutcome; exit_code: number | null; signal: number | null } | null;
  message: string | null;
  test: string | null;
  /** Relative to the repository. */
  path: string | null;
  line: number | null;
  /** With the labels the tool printed. */
  values: { label: string; value: string }[];
  /** The frame and the line, from 1 in the whole log, that state the error. Null when no line does. */
  log_seq: number | null;
  log_line: number | null;
  /** Where the output of the step stopped. */
  end_line: number | null;
  /** What to write to give the job the network, when it seems to have failed for want of it. Shown beside the failure. */
  hint: string | null;
  /** Equal for equal failures within one answer. */
  group: string;
}

/** What a list and a run's own page know about its time. All of it is about the last round of a run that ran again. */
export interface RunTimes {
  /** When it was last put to work. How long it took is `finished_ms - queued_ms`. */
  queued_ms: number;
  /** When its first job got a worker. */
  started_ms: number | null;
  finished_ms: number | null;
  /** The median of comparable runs that passed; null below three of them. */
  usual_ms: number | null;
  /** The pull request's own branch; `ref` is the one it goes into. */
  head_ref: string | null;
}

/** One row of a run list. */
export interface RunSummary extends RunTimes {
  id: RunId;
  /** Counted from 1 in its repository. */
  number: number;
  repository: Place;
  sha: string;
  ref: string | null;
  pr: number | null;
  /** What the change calls itself and who made it, where the trigger said so. Anybody may have written them. */
  subject: string | null;
  author: string | null;
  created_ms: number;
  state: RunState;
  trigger: string | null;
  pipeline: string | null;
  /** A job of it waits until somebody approves it. */
  waits_for_approval: boolean;
  /** With `include=jobs`. */
  jobs?: JobShape[];
  /** With `include=failure`: of the first job that failed. */
  failure?: (FailureReason & { job: { id: JobId; name: string }; failed_jobs: number }) | null;
}

export interface RunPage {
  runs: RunSummary[];
  /** Pass back as `after` for the next older page. */
  next: string | null;
}

export interface JobTimes {
  queued_ms: number | null;
  leased_ms: number | null;
  preparing_ms: number | null;
  running_ms: number | null;
  finalizing_ms: number | null;
  terminal_ms: number | null;
}

/** An account that did something. The name is null once it is not a member of the organization. */
export interface Actor {
  user_id: string;
  display_name: string | null;
}

export interface EarlierAttempt {
  attempt: AttemptId;
  number: number;
  state: JobState;
  failure_class: string | null;
  started_ms: number;
  finished_ms: number;
  /** Absent of the first one, and of one that followed a fault by itself. */
  started_by?: Actor;
  /** Of the newest one, while the job runs again by itself because of it. It comes a moment after the end. */
  failure?: FailureReason;
}

/** What a job asks before it goes on, and what became of it. */
export interface Approval {
  /** `unasked`: its turn has not come, or it ended before anybody answered. */
  state: "unasked" | "waiting" | "approved" | "refused" | "expired";
  /** Text of the pipeline. */
  ask: string;
  by: "members" | "admins";
  not_author: boolean;
  /** Somebody other than the author has to answer, and a machine caused the run: nobody can. */
  author_unknown: boolean;
  /** Names the question: an answer is for the one asked then. */
  asked_ms: number | null;
  /** Not for the first time. */
  asked_again: boolean;
  /** While it waits. */
  expires_ms: number | null;
  answered_ms: number | null;
  answered_by?: Actor;
  /** Of a refusal. */
  reason: string | null;
}

/** The questions that the reader may answer. */
export interface Approvals {
  approvals: {
    job: { id: JobId; name: string };
    run: { id: RunId; number: number };
    repository: Place;
    ask: string;
    asked_ms: number;
    expires_ms: number;
    /** What goes only to approved jobs and this one names. Only when asked about one run, like the next. */
    secrets?: { name: string; approval: "admins" | "not_author" }[];
    /** Of the run. Characters that nobody would see are written out. */
    inputs?: { name: string; value: string }[];
  }[];
}

export interface Job {
  id: JobId;
  name: string;
  state: JobState;
  terminal: boolean;
  failure_class: string | null;
  /** Of a skipped job: nothing changed that it is about, its `if` was false, a job it needs did not pass, or the run was canceled. */
  skip_reason: "paths" | "condition" | "dependency" | "canceled" | null;
  cancel_requested: boolean;
  /** The one a worker holds or that ended the job. Null while the job waits, also for another one. */
  attempt: AttemptId | null;
  /** Which one that is, or the one it waits for will be, from 1. */
  attempt_number: number;
  /** Who ran the job again to get it. */
  started_by?: Actor;
  /** Those before it, newest first and at most 20. */
  earlier: EarlierAttempt[];
  log_state: "pending" | "incomplete" | "complete" | null;
  fence: number;
  outputs: Record<string, string>;
  lock_wait: string | null;
  approval: Approval | null;
  timestamps: JobTimes;
  /** Of `attempt`. */
  worker: { id: string; name: string } | null;
  /** From getting a worker to its end, over the runs that `usual_ms` of the run is about. */
  usual_ms: number | null;
  failure: FailureReason | null;
  /** It failed, and its log is still being read: ask again in a second. */
  failure_pending: boolean;
}

export interface Run extends RunTimes {
  id: RunId;
  /** Counted from 1 in its repository. */
  number: number;
  /** The ids; `repository` has the names. */
  tenant: string;
  repo: string;
  repository: Place;
  /** Where its source is read. Null where the server is not known. */
  web_page: WebPage | null;
  sha: string;
  ref: string | null;
  pr: number | null;
  subject: string | null;
  author: string | null;
  created_ms: number;
  cancel_requested: boolean;
  state: RunState;
  trigger: string | null;
  pipeline: string | null;
  /** The account that started a manual run. */
  actor?: Actor;
  jobs: Job[];
  /** What other Apps' checks on GitHub say of its commit. The state of the run does not depend on them. */
  on_github: GithubCheck[];
}

export interface WebPage {
  forge: "github" | "gitlab" | "gitea";
  url: string;
}

export interface GithubCheck {
  name: string;
  /** Who reports it: "GitHub Actions". */
  app: string;
  status: "queued" | "in_progress" | "completed";
  /** GitHub's own word, once it completed. */
  conclusion: string | null;
  started_ms: number | null;
  completed_ms: number | null;
  url: string | null;
}

/** A state of a run, with the version that updates go on from. */
export interface RunEvent {
  version: string;
  finished: boolean;
  run: Run;
}

/** The same as a plain read answers it. */
export interface RunSnapshot extends RunEvent {
  changed: boolean;
}

/** The compiled pipeline (`sentinel.explain/1`), of which these are the parts the interface shows. */
export interface Pipeline {
  jobs: {
    name: string;
    needs: string[];
    image: string;
    cpu_millis: number;
    memory_bytes: number;
    steps: { id: string; timeout_secs: number; [field: string]: unknown }[];
    /** The containers beside the job. */
    services?: { name: string; [field: string]: unknown }[] | null;
    [field: string]: unknown;
  }[];
  [field: string]: unknown;
}

export interface Artifact {
  id: string;
  /** Stored by a job, or attached to the run by somebody. */
  origin: "job" | "run";
  run: RunId;
  job: JobId | null;
  job_name: string | null;
  attempt: AttemptId | null;
  name: string;
  state: string;
  manifest_version: number | null;
  entries: number;
  bytes: number;
  class: string;
  charged_bytes: number;
  retain_until_ms: number;
  pinned_ms: number | null;
  created_ms: number;
  failure: string | null;
  uploader?: Actor;
}

export interface Artifacts {
  tenant: string;
  artifacts: Artifact[];
}

/** What the steps of a run wrote about themselves, as the controller made HTML of it. Its markup is the controller's own. */
export interface Summaries {
  tenant: string;
  untrusted: boolean;
  jobs: JobSummary[];
}

export interface JobSummary {
  job: JobId;
  name: string;
  attempt: AttemptId;
  bytes: number;
  /** Null when the answer had no room for it. */
  steps: { index: number; id: string; bytes: number; html: string }[] | null;
}

export interface ArtifactFile {
  path: string;
  digest: string;
  len: number;
  mode: number;
  /** What the controller will show inline; null means download only. */
  preview: "text" | "image" | null;
}

export interface ArtifactDetail extends Artifact {
  tenant: string;
  manifest?: { version: number; digest: string; payload_len: number; entries: ArtifactFile[] };
}

export type StepOutcome =
  | "passed"
  | "skipped"
  | "failed"
  | "signaled"
  | "out_of_memory"
  | "timed_out"
  | "runtime"
  | "not_run"
  | "allowed_failure";

export interface StepRecord {
  index: number;
  id: string;
  outcome: StepOutcome;
  /** Only with `allowed_failure`: how the step ended. */
  allowed?: StepOutcome;
  exit_code?: number;
  signal?: number;
  duration_ns?: number;
}

export interface Finalizer {
  outcome: StepOutcome;
  duration_ns: number | null;
  /** One line that says what went wrong; empty when nothing did. */
  annotation: string;
}

/** What a settled attempt reported about its steps; absent until it settles. */
export type AttemptSteps =
  | { attempt: AttemptId; present: false }
  | {
      attempt: AttemptId;
      present: true;
      /** Phases the worker measured, in nanoseconds; an unmeasured phase is missing, never zero. */
      timings_ns: Record<string, number>;
      image_present: boolean | null;
      guest_image: unknown;
      /** The services that had ended by themselves before the job did, by name. */
      services_ended: string[];
      /** The processes of the job that the kernel killed for lack of memory, also those of steps that passed. */
      oom_kills: number;
      reuse: unknown;
      steps: StepRecord[];
      /** What `finalize` did, which never changes the result. */
      finalizer: Finalizer | null;
      detail: string | null;
    };

export interface CacheUse {
  name: string;
  outcome: string;
  bytes?: number | null;
  /** What storing it afterwards came to: "sealed", "unchanged", "too_slow" and others. */
  publish?: string | null;
  [field: string]: unknown;
}

/** What a settled attempt reported about its caches; absent until it settles. */
export type AttemptCaches =
  | { attempt: AttemptId; present: false }
  | { attempt: AttemptId; present: true; image_present: boolean | null; caches: CacheUse[] };

export interface Diagnostic {
  severity: string;
  message: string;
  source?: { path: string; line?: number | null; [field: string]: unknown } | null;
  test?: { name: string; [field: string]: unknown } | null;
  evidence?: { step_index: number; start: { sequence: number; [field: string]: unknown }; [field: string]: unknown }[];
  [field: string]: unknown;
}

/** The controller's bounded account of why an attempt failed (`sentinel.failure/1`). */
export interface Failure {
  schema: "sentinel.failure/1";
  attempt: AttemptId;
  run: RunId;
  job: JobId;
  authoritative: { current_attempt: boolean; job_state: JobState | null; failure_class: string | null };
  failed_step: {
    index: number;
    id: string;
    outcome: StepOutcome;
    exit_code: number | null;
    signal: number | null;
  } | null;
  reports: { report: { diagnostics: Diagnostic[]; [field: string]: unknown }; [field: string]: unknown }[];
  tail: {
    frames: {
      sequence: number;
      step: number;
      stream: string;
      text?: string;
      binary?: boolean;
      bytes?: number;
      [field: string]: unknown;
    }[];
  };
  truncated: boolean;
  omitted_diagnostics: number;
  log_complete: boolean;
  /** As in `FailureReason`. */
  hint: string | null;
  [field: string]: unknown;
}

export interface LogFrame {
  seq: number;
  step: number;
  stream: "stdout" | "stderr";
  text: string;
}

/** Who had something deleted. The name is null for whoever is no member: an administrator of the platform, or somebody who has left. */
export interface DeletedBy {
  name: string | null;
  platform: boolean;
}

/** That a log was deleted, and by whom. Nobody: its storage time was over. */
export interface LogGone {
  expired_ms: number;
  deleted_by?: DeletedBy | null;
}

export interface LogPage {
  attempt: AttemptId;
  /** The line of the whole log, from 1, on which the first frame starts; null without frames. */
  first_line: number | null;
  frames: LogFrame[];
  /** The log has its end marker: nothing will be added. */
  complete: boolean;
  /** Ranges of frames that were never stored. */
  gaps: [number, number][];
  /** Set when the page was cut and more is stored already. */
  next_after: number | null;
  next?: string;
  step_done: boolean;
  seek?: { line?: number; at_ms?: number; after: number; found?: boolean; exact?: boolean; until?: number | null; complete: boolean } | null;
  /** Set once the log was deleted. */
  expired_ms?: number;
  deleted_by?: DeletedBy | null;
}

/** What the log stream sends: several frames at a time. */
export interface FramesEvent {
  first_line: number;
  frames: LogFrame[];
  /** Frames never stored that these pass over. */
  gaps: [number, number][];
}

/** What it ends with. */
export interface CompleteEvent {
  attempt: AttemptId;
  /** Every range that was never stored. */
  gaps: [number, number][];
  expired_ms?: number;
  deleted_by?: DeletedBy | null;
}

/** What both streams say about themselves. */
export interface StatusEvent {
  state: "live" | "waiting" | "overdue" | "stopping";
}

/** A log's lines, bytes and time at some of its frames. */
export interface LogOutline {
  attempt: AttemptId;
  complete: boolean;
  lines: number;
  bytes: number;
  /** Up to and with frame `seq`: whole lines, bytes, when they were stored, and the step. */
  points: [seq: number, line: number, bytes: number, at_ms: number, step: number][];
  expired_ms?: number;
  deleted_by?: DeletedBy | null;
}

/** Lines of a file at the commit of an attempt. Only the place that the attempt's failure names is answered. */
export interface SourceExcerpt {
  attempt: AttemptId;
  sha: string;
  path: string;
  line: number;
  first_line: number;
  lines: string[];
  total_lines: number;
}

/** One value a pipeline asks whoever starts it for. Without a `default` it has to be given. */
export type RunInput = { name: string; description: string | null } & (
  | { type: "string"; default: string | null; min_length: number; max_length: number }
  | { type: "choice"; default: string | null; values: string[] }
  | { type: "boolean"; default: boolean | null }
  | { type: "integer"; default: number | null; min: number; max: number }
);

export interface StartablePipeline {
  /** Null for the one the file has without a name. */
  name: string | null;
  /** It says `manual` in its `on`. */
  manual: boolean;
  jobs: string[];
  inputs: RunInput[];
}

/** `GET …/start`: what somebody can start by hand at the tip of a branch. `POST …/runs` gets `source` back as it is. */
export interface Startable {
  path: string;
  default_branch: string | null;
  /** The default one first. */
  branches: string[];
  more_branches: boolean;
  branch: string | null;
  /** `empty`: no branch has a commit that may be built. */
  state: "valid" | "invalid" | "missing" | "empty";
  error: { line: number | null; message: string } | null;
  pipelines: StartablePipeline[];
  source: { sha: string; ref: string } | null;
}

/** What became of `POST /runs/{id}/rerun`. */
export interface Rerun {
  run: RunId;
  jobs: { id: JobId; state: JobState }[];
}

/** Runs by when they were created and their state now. A state without runs is missing. */
export interface RunHistogram {
  since_ms: number;
  until_ms: number;
  bucket_ms: number;
  buckets: Partial<Record<RunState, number>>[];
}

/** How a repository's default branch does. */
export interface RepositorySummary {
  id: string;
  repository: Place;
  /** Null while nobody knows it; the row is then about every run of the repository. */
  branch: string | null;
  /** The pipeline that `usual_ms`, `days` and `change_ms` are about. */
  pipeline: string | null;
  /** Of the newest commit with a verdict; null when none has one. Without a `branch` it is only ever a failure. */
  state: Outcome | null;
  /** Only without a `branch`: the one that `state` is of, or else the one with the newest verdict. */
  instead: { branch: string; state: Outcome } | null;
  /** The run that `state`, or else `instead`, is of. One started by hand decides only where no push and no schedule does. */
  by: { run: RunId; trigger: "push" | "schedule" | "manual" } | null;
  last_run_ms: number | null;
  usual_ms: number | null;
  /** The last 60 finished runs, oldest first. */
  results: [state: Outcome, ms: number | null][];
  /** The last 14 whole UTC days on which a run finished, oldest first. A run with nothing but allowed failures counts as passed. */
  days: { day_ms: number; median_ms: number | null; passed: number; failed: number }[];
  change_ms: number | null;
  /** The newest push or pull request within a day that no run came of, unless its branch has started one since. */
  unstarted: Unstarted | null;
}

/** A push or pull request that is in no list of runs. */
export interface Unstarted {
  event: string;
  ref: string | null;
  subject: string | null;
  /** Null while it waits. */
  reason: string | null;
  detail: string | null;
  received_ms: number;
  /** When one that waits for somebody else's server is tried again. */
  next_attempt_ms: number | null;
}

/** With `brief=true`: without what a list of names does not draw. */
export interface RepositoriesBrief extends Omit<RepositoriesSummary, "repositories"> {
  repositories: Omit<RepositorySummary, "results" | "days" | "change_ms" | "unstarted">[];
}

export interface RepositoriesSummary {
  /** The newest run first; asked for by standing, what fails before the others. */
  repositories: RepositorySummary[];
  /** Every repository that was asked for, on all pages. */
  total: number;
  /** Goes back as `after`. */
  next: string | null;
  /** Asked for by standing: how those that were asked for stand, on all pages, … */
  standing?: Standings;
  /** … and all of each organization of the reader. */
  organizations?: (Standings & { tenant: string })[];
}

/** How many default branches are in which state. */
export interface Standings {
  /** With those whose default branch is not known and that have another one failing. */
  failing: number;
  not_failing: number;
  /** Their default branch is not known, and no branch is seen failing. */
  unnamed: number;
  /** Without a finished run. */
  none: number;
  /** Behind the 2,000 last used, which are not looked at. */
  unread: number;
}

export interface LogMatches {
  attempt: AttemptId;
  matches: LogFrame[];
  next_after: number | null;
  next_carry: string | null;
  complete: boolean;
  expired_ms?: number;
  deleted_by?: DeletedBy | null;
}
