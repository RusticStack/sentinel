/** The controller's JSON behind the pages that administer an organization or the platform. Checked like `types.ts`. */
import type { Tenant } from "./types.ts";

export type Role = Tenant["role"];

export interface Organization {
  slug: string;
  kind: Tenant["kind"];
  membership: Tenant["membership"];
  github_installation: boolean;
  /** Null for a platform administrator who is not a member. */
  role: Role | null;
  created_ms: number;
  github_sync?: { confirmed_ms: number | null; check_due: boolean; unanswered: number };
  /** Only for administrators. */
  auto_join?: { applies: boolean; domains: string[] };
}

export interface Member {
  user: string;
  display_name: string;
  username: string | null;
  kind: "person" | "service";
  role: Role;
  active: boolean;
  source: "app" | "github";
  synced_ms: number | null;
}

export interface Members {
  members: Member[];
  next: string | null;
}

export interface Invitation {
  id: string;
  email: string | null;
  role: Role | null;
  expires_ms: number;
  state: "pending" | "redeemed" | "revoked" | "expired";
}

export interface Invitations {
  invitations: Invitation[];
}

export type Source =
  | { bound: false }
  | {
      bound: true;
      remote: string;
      allowed_refs: string[];
      pipeline_path: string;
      trust_pinned: boolean;
      version: number;
      revoked: boolean;
      github_repository_id: number | null;
    };

export interface Secret {
  id: string;
  tenant: string;
  repo: string | null;
  name: string;
  /** What a change must name, so that two people cannot overwrite each other unseen. */
  version: number;
  active: boolean;
  created_ms: number;
  updated_ms: number;
}

export interface Secrets {
  tenant: string;
  repo: string | null;
  secrets: Secret[];
  next: string | null;
}

export interface AllowedRepositories {
  tenant: string;
  secret: string;
  repos: { id: string; name: string }[];
  next: string | null;
}

/** Which jobs of a repository get a secret. An empty job or step means every one. */
export interface SecretBinding {
  repo: string;
  job: string;
  step: string;
  name: string;
  secret: string;
  override_tenant: boolean;
}

export interface SecretBindings {
  tenant: string;
  repo: string;
  bindings: SecretBinding[];
  next: string | null;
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

export interface Grants {
  grants: Grant[];
}

/** Limits as somebody set them. Null inherits; a quota of 0 is "no limit", which is not the same. */
export interface StoragePolicy {
  quota_bytes: number | null;
  log_retention_ms: number | null;
  artifact_retention_ms: number | null;
  soft_percent: number | null;
  hard_percent: number | null;
}

export interface StorageLimits {
  /** 0 is no limit. */
  tenant_quota_bytes: number;
  repo_quota_bytes: number;
  log_retention_ms: number;
  artifact_retention_ms: number;
  soft_percent: number;
  hard_percent: number;
}

export interface StorageClasses {
  artifacts: number;
  uploads: number;
  logs: number;
  /** The classes the quota counts. */
  counted: string[];
  [other: string]: number | string[];
}

export interface StorageItem {
  id: string;
  name: string;
  class: string;
  repo: string | null;
  bytes: number;
  expires_ms: number;
  pinned: boolean;
}

export interface Storage {
  usage: { object_bytes: number; log_bytes: number };
  classes: StorageClasses;
  policy: StoragePolicy;
  effective: StorageLimits;
  thresholds: { state: "ok" | "soft" | "hard"; soft_limit_bytes: number; hard_limit_bytes: number };
  /** One snapshot per day, newest first. */
  trend: { day: number; taken_ms: number; stored_bytes: number; classes: StorageClasses }[];
  largest: StorageItem[];
  expiring: { window_ms: number; artifact_bytes: number; artifacts: number; log_bytes: number; logs: number; soonest: StorageItem[] };
  /** The last warning about the quota that still stands. */
  notice: { threshold_percent: number; used_bytes: number; limit_bytes: number; delivery: "mail" | "in_app"; notified_ms: number } | null;
  repos: {
    id: string;
    name: string;
    usage: { artifact_bytes: number; log_bytes: number };
    policy: StoragePolicy;
    effective: StorageLimits;
  }[];
}

export interface RunnerMode {
  enabled: boolean;
  /** The labels a workflow may name in `runs-on`. */
  classes: string[];
  /** GitHub App permissions its installations still lack. */
  missing: string[];
  [other: string]: unknown;
}

export interface OrganizationAudit {
  events: { seq: number; at_ms: number; action: string; target: string | null; actor: string | null; via: string; client: string | null }[];
  next: number | null;
}

export interface PlatformTenant {
  id: string;
  slug: string;
  kind: Tenant["kind"];
  active: boolean;
  created_ms: number;
  members: number;
  usage_bytes: number;
  /** The quota in force; 0 is no limit. */
  quota_bytes: number;
  /** Whether that quota is its own rather than the platform's default. */
  quota_set: boolean;
  log_retention_ms: number | null;
  artifact_retention_ms: number | null;
  used_percent: number | null;
  state: "ok" | "soft" | "hard";
  soft_limit_bytes: number;
  hard_limit_bytes: number;
}

export interface PlatformTenants {
  tenants: PlatformTenant[];
  next: string | null;
}

export interface Applications {
  pending: { user: string; display_name: string; email: string | null; email_verified: boolean; applied_ms: number }[];
}

export interface AdmissionPolicy {
  registration: "closed" | "invite_only" | "approval_required";
  tenant_creation: "super_admin_only" | "approved_users";
  installation_binding: "super_admin_only" | "tenant_admins";
}

export interface Pool {
  id: string;
  name: string;
  kind: "shared" | "dedicated";
  owner: string | null;
  active: boolean;
  grants: string[];
  workers: number;
}

export interface Pools {
  pools: Pool[];
}

export interface PlatformStorage {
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
  removed: { artifacts: number; logs: number; objects: number; bytes: number };
  quota_bytes: number;
  tenant_quota_bytes: number;
  personal_quota_bytes: number;
  soft_percent: number;
  hard_percent: number;
  log_retention_ms: number;
  artifact_retention_ms: number;
  run_artifact_bytes: number;
  [other: string]: unknown;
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
    [other: string]: unknown;
  };
  backups: {
    id: string;
    started_ms: number;
    took_ms: number;
    version: string;
    metadata_bytes: number;
    objects: number;
    key_required: boolean;
    [other: string]: unknown;
  }[];
}

export interface PlatformAudit {
  events: { seq: number; at_ms: number; event: string; actor: string | null; subject: string | null; host_local: boolean; detail: string | null }[];
  next: number | null;
}

/** What the platform approved for a machine. Null is no ceiling. */
export interface HostPolicy {
  cpu_millis: number | null;
  memory_bytes: number | null;
  disk_bytes: number | null;
  priority: number;
}

interface HostSize {
  cpu_millis: number;
  memory_bytes: number;
  disk_bytes: number;
}

export interface HostView {
  approved: HostPolicy;
  reported: HostSize;
  effective: HostSize;
  reserved: HostSize;
  over_cap: HostSize & { over: boolean };
}

export interface Host {
  id: string;
  pool: string;
  name: string;
  arch: string;
  enrolled_ms: number;
  last_seen_ms: number | null;
  connected: boolean;
  software: string | null;
  /** False while its runtime does not work: it is connected, but no job can run on it. */
  ready: boolean;
  /** The address it connects from. */
  source: string | null;
  isolation: string[];
  /** It runs another version than the controller's. */
  outdated: boolean;
  /** Set once it is being removed. */
  uninstall_requested_ms: number | null;
  host: HostView;
}

export interface Hosts {
  workers: Host[];
  /** What an administrator runs on an outdated machine. */
  upgrade_command: string;
}

/** Whether machines can be added, and how this controller is reached by them. */
export interface WorkerSetup {
  ready: boolean;
  /** What an operator has to change first, in sentences. */
  problems: { code: string; message: string }[];
  /** Missing, like everything below, from a controller that was built without worker archives. */
  address?: string | null;
  listen?: string;
  /** Only machines on the controller's private network can connect. */
  private?: boolean;
  version?: string;
  archs?: string[];
  script?: { url: string; sha256: string } | null;
  upgrade_command?: string;
  /** The controller's own addresses, private networks first. */
  addresses?: { address: string; interface: string; network: "tailscale" | "wireguard" | "private" | "public" }[];
}

export type EnrollmentState = "waiting" | "installing" | "enrolled" | "connected" | "withdrawn" | "expired";

export interface Enrollment {
  id: string;
  pool: string;
  state: EnrollmentState;
  created_ms: number;
  expires_ms: number;
  host: HostPolicy;
  worker: string | null;
}

export interface EnrollmentDetail extends Enrollment {
  machine: Host | null;
}

export interface Enrollments {
  enrollments: Enrollment[];
  next_before: number | null;
}

/** The answer to a new enrollment: the only time its command is told. */
export interface IssuedEnrollment {
  id: string;
  pool: string;
  expires_ms: number;
  host: HostPolicy;
  command: string;
  secret: string;
  script: { url: string; sha256: string };
}
