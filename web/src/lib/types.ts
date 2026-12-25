export type Role = "reader" | "operator" | "admin";

export interface Me {
  user: string;
  username: string | null;
  email?: string | null;
  email_verified?: boolean;
  super_admin: boolean;
  via: "bearer" | "session" | "oauth";
  scopes: string[];
  stepped_up: boolean;
  mfa: boolean;
  csrf?: string;
}

export type NamespaceKind = "personal" | "organization";
export type MembershipSource = "app" | "github";

export interface TenantChoice { slug: string; role: Role; kind?: NamespaceKind; membership?: MembershipSource }

export interface NamespaceSettings {
  slug: string;
  kind: NamespaceKind;
  membership: MembershipSource;
  github_installation: boolean;
  role: Role | null;
  created_ms: number;
  github_sync?: { confirmed_ms: number | null; check_due: boolean; unanswered: number };
  /** Administrators only: the operator's read-only domain rule. */
  auto_join?: { applies: boolean; domains: string[] };
}

export interface Invitation {
  id: string;
  email: string | null;
  role: Role | null;
  expires_ms: number;
  state: "pending" | "redeemed" | "revoked" | "expired";
}

export interface Security {
  password: boolean;
  mfa: { enrolled: boolean; pending: boolean; recovery_codes_remaining: number };
  identities: { provider: string; linked_ms: number }[];
  github_link: boolean;
}

export interface Member {
  user: string;
  display_name: string;
  username: string | null;
  kind: "person" | "service";
  role: Role;
  active: boolean;
  source?: "app" | "github";
  synced_ms?: number | null;
}

export interface Grant {
  id: string;
  user: string;
  client_id: string;
  kind: string;
  scope: string;
  tenant: string | null;
  repo: string | null;
  name: string | null;
  created_ms: number;
  expires_ms: number;
  last_used_ms: number | null;
  revoked: boolean;
}

export interface RunSummary {
  id: string;
  sha: string;
  created_ms: number;
  state: string;
  trigger: string | null;
  ref: string | null;
  pr: number | null;
}

export interface JobTimestamps {
  queued_ms: number | null;
  leased_ms: number | null;
  preparing_ms: number | null;
  running_ms: number | null;
  finalizing_ms: number | null;
  terminal_ms: number | null;
}

export interface JobStatus {
  id: string;
  name: string;
  state: string;
  terminal: boolean;
  failure_class: string | null;
  cancel_requested: boolean;
  attempt: string | null;
  log_state: "pending" | "incomplete" | "complete" | null;
  fence: number;
  /** Declared outputs the job exported; plain text, public within the tenant. */
  outputs: Record<string, string>;
  timestamps: JobTimestamps;
}

/** The Sentinel account that started a manual run; `display_name` is null once it left the tenant. */
export interface RunActor { user_id: string; display_name: string | null }

export interface Run {
  id: string;
  tenant: string;
  repo: string;
  sha: string;
  created_ms: number;
  cancel_requested: boolean;
  state: string;
  trigger: string | null;
  /** Absent for a webhook run: the provider's sender is not a Sentinel principal. */
  actor?: RunActor;
  jobs: JobStatus[];
}

export interface Explanation {
  jobs: { name: string; needs: string[]; image: string; cpu_millis: number; memory_bytes: number; steps: { id: string; timeout_secs: number }[] }[];
}

export interface StepRecord { index: number; id: string; outcome: string; exit_code?: number; signal?: number; duration_ns?: number }

/** A summary exists once the attempt has settled; before that only `present: false` comes back. */
export type Steps =
  | { attempt: string; present: false }
  | { attempt: string; present: true; timings_ns: Record<string, number>; steps: StepRecord[] };

export interface Frame { seq: number; step: number; stream: "stdout" | "stderr"; text: string }

export interface LogPage {
  attempt: string;
  frames: Frame[];
  complete: boolean;
  gaps: [number, number][];
  next_after: number | null;
  /** Absent in the reply for a log past its retention (`expired_ms` is set instead). */
  next?: string;
  step_done: boolean;
  expired_ms?: number;
}

export interface Backups {
  configured: boolean;
  scheduler?: {
    target: string;
    interval_secs: number;
    keep: number;
    running: boolean;
    last_success_ms: number | null;
    last_failure_ms: number | null;
    last_failure: string | null;
    last_backup: { id: string; took_ms: number; objects: number; objects_copied: number; object_bytes_copied: number; log_bytes_copied: number } | null;
  };
  backups: { id: string; started_ms: number; took_ms: number; schema: number; version: string; metadata_bytes: number; objects: number; objects_remote_only: number; key_required: boolean; key_ids: number[] }[];
}

/** A storage policy as set; `null` inherits. A repository row never carries a threshold: the line is the tenant's. */
export interface StoragePolicy {
  quota_bytes: number | null;
  log_retention_ms: number | null;
  artifact_retention_ms: number | null;
  soft_percent?: number | null;
  hard_percent?: number | null;
}

export interface StorageEffective {
  tenant_quota_bytes: number;
  repo_quota_bytes: number;
  log_retention_ms: number;
  artifact_retention_ms: number;
  soft_percent: number;
  hard_percent: number;
}

/** A tenant's stored bytes split by what holds them; `counted` names the classes its quota counts. */
export interface StorageClasses {
  artifacts: number;
  uploads: number;
  logs: number;
  remote_cache: number;
  actions_cache: number;
  worker_cache: number;
  counted: string[];
}

/** One artifact the storage page lists: what it holds and when it goes. */
export interface StorageItem {
  id: string;
  name: string;
  class: string;
  repo: string | null;
  bytes: number;
  expires_ms: number;
  pinned: boolean;
}

/** A day's snapshot of the tenant's classes, newest first. */
export interface StorageTrendDay {
  day: number;
  taken_ms: number;
  stored_bytes: number;
  classes: StorageClasses;
}

export interface TenantStorage {
  usage: { object_bytes: number; log_bytes: number };
  classes: StorageClasses;
  policy: StoragePolicy;
  effective: StorageEffective;
  thresholds: { state: "ok" | "soft" | "hard"; soft_limit_bytes: number; hard_limit_bytes: number };
  trend: StorageTrendDay[];
  largest: StorageItem[];
  expiring: {
    window_ms: number;
    artifact_bytes: number;
    artifacts: number;
    log_bytes: number;
    logs: number;
    soonest: StorageItem[];
  };
  notice: { threshold_percent: number; used_bytes: number; limit_bytes: number; delivery: "mail" | "in_app"; notified_ms: number } | null;
  repos: {
    id: string;
    name: string;
    usage: { artifact_bytes: number; log_bytes: number };
    policy: StoragePolicy;
    effective: StorageEffective;
  }[];
}

export interface DeploymentStorage {
  filesystem_bytes: number | null;
  free_bytes: number | null;
  metadata_bytes: number;
  admission_open: boolean | null;
  inflight_bytes: number | null;
  watermarks: {
    reserve_bytes: number;
    configured_reserve_bytes: number;
    low_watermark_bytes: number;
    high_watermark_bytes: number;
    log_floor_bytes: number;
  } | null;
  stored_bytes: number;
  quota_bytes: number;
  tenant_quota_bytes: number;
  soft_percent: number;
  hard_percent: number;
  log_retention_ms: number;
  artifact_retention_ms: number;
  run_artifact_bytes: number;
  s3: {
    state: "healthy" | "degraded" | "unknown";
    backlog_bytes: number;
    backlog_full: boolean;
    oldest_unreplicated_ms: number | null;
    unreplicated_logs: number;
    local_bytes: number;
    last_success_ms: number | null;
    last_failure_ms: number | null;
    consecutive_failures: number;
    last_error: string | null;
    replicated_objects: number;
    replicated_bytes: number;
    replicated_logs: number;
    evicted_objects: number;
    fetched_objects: number;
    deleted_copies: number;
    aborted_uploads: number;
  } | null;
}

export interface ApiErrorBody { code: string; message: string; details?: Record<string, any> }

export interface Capacity { cpu_millis: number; memory_bytes: number; disk_bytes?: number }

export interface Worker {
  id: string;
  name: string;
  arch: string;
  protocol: number;
  software: string | null;
  connected: boolean;
  last_seen_ms: number | null;
  transport: { path: string; reconnects: number; bytes_in: number; bytes_out: number; rtt_ns?: number; helper_version?: string } | null;
  draining: boolean;
  draining_since_ms?: number;
  labels: string[];
  held_attempts: number;
  held: Capacity;
  free: Capacity;
  capacity?: Capacity;
  cache_bytes?: number;
  host_workers?: number;
}

export interface Pool { id: string; name: string; active: boolean; kind: "shared" | "dedicated"; workers: Worker[] }

export interface RepoSync {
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
