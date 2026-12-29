/**
 * The controller's JSON behind the pages about waiting work, machines and history, as it is on the wire. Checked like
 * `types.ts`.
 */
import type { AttemptId, FailureReason, JobId, JobState, LogFrame, Place, RunId } from "./types.ts";

interface Named {
  id: string;
  name: string;
}

/** Why a job is not running. Only the facts its `code` speaks of are there: what was asked, what there is, and who comes nearest. */
export interface WaitReason {
  code: string;
  /** The same in words, for the middle of a sentence. */
  text: string;
  detail?: string;
  resource?: string;
  /** Of an organization without a worker. */
  pools?: number;
  os?: string;
  isolation?: string | null;
  docker?: boolean;
  arch?: string | null;
  labels?: string[];
  /** Those of `labels` that no worker has. */
  nowhere?: string[];
  /** Architectures, or systems with their ways to isolate a job. */
  have?: string[] | { os: string; isolation: string[] }[];
  cpu_millis?: number;
  memory_bytes?: number;
  disk_bytes?: number;
  cpu_short?: number;
  memory_short?: number;
  disk_short?: number;
  /** It asks for what a job gets that names no resources. */
  usual_size?: boolean;
  closest?: (Named & { lacks?: string[]; cpu_millis?: number; memory_bytes?: number; disk_bytes?: number }) | null;
  /** The ones that could run it and are away, draining or held off, and how many more. */
  workers?: Named[];
  more?: number;
}

export interface QueuedJob {
  job: JobId;
  name: string;
  run: RunId;
  repo: string;
  age_ms: number;
  reason: WaitReason;
  /** What ended its last attempt, of a job that runs again by itself. */
  fault?: Fault;
}

export interface Fault {
  failure_class: string | null;
  /** Null until it is known. */
  failure?: FailureReason | null;
}

export interface Queue {
  jobs: QueuedJob[];
  /** Waiting jobs the reader may see, of which `jobs` are the oldest. */
  total: number;
  truncated: boolean;
  placement_paused: string | null;
}

export interface Capacity {
  cpu_millis: number;
  memory_bytes: number;
  disk_bytes?: number;
}

export interface Worker {
  id: string;
  name: string;
  arch: string;
  protocol: number;
  software: string | null;
  connected: boolean;
  last_seen_ms: number | null;
  /** Platform administrators alone are told, as of the next ones that may be missing. */
  transport?: { reconnects: number; bytes_in: number; bytes_out: number; rtt_ns?: number } | null;
  draining: boolean;
  /** Others than its operator can get root on the machine. */
  exposed: boolean;
  draining_since_ms?: number;
  /** It lost several jobs in a row that others then ran. Until this time it gets none, then one at a time until one starts. */
  held_off_until_ms?: number;
  labels: string[];
  /** Of the asked organization alone, unless a platform administrator asks. */
  held_attempts: number;
  held: Capacity;
  /** Left out for a reader who is not to know how much others use. */
  free?: Capacity;
  /** Missing until the worker has reported it. */
  capacity?: Capacity;
  cache_bytes?: number;
  host_workers?: number;
}

export interface Workers {
  /** `kind` is there for platform administrators only, `share` for who has another organization's share of the pool too. */
  pools: { id: string; name: string; kind?: "shared" | "dedicated"; share?: true; workers: Worker[] }[];
}

/** An attempt that held a part of a worker. */
export interface WorkerJob {
  attempt: AttemptId;
  job: JobId;
  name: string;
  run: RunId;
  repository: Place;
  /** Null when the job has run again since. */
  state: JobState | null;
  cpu_millis: number;
  memory_bytes: number;
  from_ms: number;
  /** Null while it holds it. */
  to_ms: number | null;
}

/** What a worker ran of late, oldest first. */
export interface WorkerJobs {
  worker: { id: string; name: string };
  since_ms: number;
  now_ms: number;
  jobs: WorkerJob[];
  truncated: boolean;
  /** What it runs now that the reader may not see. */
  others: { jobs: number; cpu_millis: number };
}

/** One repository's checks waiting to reach GitHub, and its deliveries waiting to be read. */
export interface RepositorySync {
  id: string;
  name: string;
  pending: number;
  oldest_pending_ms: number | null;
  refused: number;
  last_refused_ms: number | null;
  last_published_ms: number | null;
  open_deliveries: number;
  oldest_delivery_ms: number | null;
}

export interface Sync {
  now_ms: number;
  since_ms: number;
  repos: RepositorySync[];
  /** The newest results GitHub did not take, among these repositories. `reason` is GitHub's own text. */
  refusals?: { repository: { id: string; name: string }; run: string | null; job: string | null; check: string; reason: string; at_ms: number }[];
  next: string | null;
}

export type Phase = "checkout" | "checkout_fetch" | "checkout_materialize" | "image_pull" | "container_start" | "services" | "steps" | "finalize";

export interface Percentiles {
  count: number;
  p50_ns: number;
  p95_ns: number;
}

export interface Sample {
  run: RunId;
  /** The run's, counted in its repository. */
  number: number;
  attempt: AttemptId;
  fence: number;
  created_ms: number;
  timings_ns: Partial<Record<Phase, number>>;
  total_ns?: number;
}

export interface JobDurations {
  job: string;
  attempts: number;
  total: Percentiles | null;
  phases: Partial<Record<Phase, Percentiles>>;
  /** Only when one job was asked for. */
  samples?: Sample[];
}

export interface Durations {
  window: { requested: number; runs: number; oldest_ms: number | null; newest_ms: number | null };
  jobs: JobDurations[];
  truncated: boolean;
  unreadable: number;
}

export interface ComparedAttempt {
  attempt: AttemptId;
  run: RunId;
  /** The run's, counted in its repository. */
  number: number;
  fence: number;
  created_ms: number;
  /** False until the attempt has reported its timings. */
  present: boolean;
  timings_ns?: Partial<Record<Phase, number>>;
  total_ns?: number;
}

export interface Comparison {
  job: string;
  base: ComparedAttempt;
  head: ComparedAttempt;
  delta_ns: Partial<Record<Phase | "total", number>>;
}

export interface FlakyTest {
  identity: string;
  suite: string | null;
  name: string;
  attempts: number;
  failed: number;
  passed: number;
  skipped: number;
  commits: number;
  /** Commits on which it failed and then passed. */
  flakes: number;
  /** Flakes per 10,000 commits. */
  rate_bps: number;
  last_failed_ms: number | null;
}

export interface FlakyTests {
  repository: string;
  window: { days: number; since_ms: number; rows: number; oldest_ms: number | null; newest_ms: number | null };
  tests: FlakyTest[];
  /** Tests that failed on every attempt, which are broken rather than flaky. */
  broken: number;
  truncated: boolean;
}

export interface RepositoryMatch extends LogFrame {
  run: RunId;
  /** The run's, counted in its repository. */
  number: number;
  job: string;
  attempt: AttemptId;
}

export interface SearchPosition {
  run: RunId;
  attempt: AttemptId;
  after: number;
  carry: string | null;
  runs: number;
}

export interface RepositoryMatches {
  matches: RepositoryMatch[];
  attempts_scanned: number;
  scanned_bytes: number;
  expired_attempts: number;
  missing_logs: number;
  runs_in_window: number;
  /** Where to go on; null once the window was searched to its end. */
  next: SearchPosition | null;
  complete: boolean;
}
