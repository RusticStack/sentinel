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

export type Outcome = "passed" | "failed" | "infra_failed" | "timed_out" | "canceled" | "skipped";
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

/** One row of a run list. */
export interface RunSummary {
  id: RunId;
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

export interface Job {
  id: JobId;
  name: string;
  state: JobState;
  terminal: boolean;
  failure_class: string | null;
  cancel_requested: boolean;
  /** The current attempt; a re-run replaces it and raises `fence`. */
  attempt: AttemptId | null;
  log_state: "pending" | "incomplete" | "complete" | null;
  fence: number;
  outputs: Record<string, string>;
  lock_wait: string | null;
  /** Attempts lost to infrastructure faults that the job was run again after by itself, newest first. */
  lost: { attempt: AttemptId; failure_class: string }[];
  timestamps: JobTimes;
}

export interface Run {
  id: RunId;
  /** The ids; `repository` has the names. */
  tenant: string;
  repo: string;
  repository: Place;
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
  /** The Sentinel account that started a manual run; `display_name` is null once it left the tenant. */
  actor?: { user_id: string; display_name: string | null };
  jobs: Job[];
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
  uploader?: { user_id: string; display_name: string | null };
}

export interface Artifacts {
  tenant: string;
  artifacts: Artifact[];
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
  | "not_run";

export interface StepRecord {
  index: number;
  id: string;
  outcome: StepOutcome;
  exit_code?: number;
  signal?: number;
  duration_ns?: number;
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
      reuse: unknown;
      steps: StepRecord[];
      detail: string | null;
    };

export interface CacheUse {
  name: string;
  outcome: string;
  bytes?: number | null;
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
  [field: string]: unknown;
}

export interface LogFrame {
  seq: number;
  step: number;
  stream: "stdout" | "stderr";
  text: string;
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
  /** Set once retention removed the log. */
  expired_ms?: number;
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
}

/** What both streams say about themselves. */
export interface StatusEvent {
  state: "live" | "waiting" | "overdue" | "stopping";
}

export interface LogMatches {
  attempt: AttemptId;
  matches: LogFrame[];
  next_after: number | null;
  next_carry: string | null;
  complete: boolean;
  expired_ms?: number;
}
