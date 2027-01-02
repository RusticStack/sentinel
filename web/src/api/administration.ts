/** The controller's JSON behind the pages that administer an organization or the platform. Checked like `types.ts`. */
import type { DeletedBy, Tenant } from "./types.ts";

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
  /** The last day (UTC) with a browser session of the account. */
  last_here: string | null;
  /** Null for a service account. */
  second_factor: boolean | null;
}

export interface Members {
  members: Member[];
  next: string | null;
}

export type Access = "read" | "run" | "publish" | "secrets";

/** What an account may do in a repository: what it was given, and what that comes to with its role. */
interface Given {
  access: Access[];
  may: Access[];
  source: "app" | "github";
}

/** What one member was given, by repository. */
export interface MemberAccess {
  user: string;
  role: Role;
  repositories: (Given & { name: string })[];
  next: string | null;
}

/** What each member was given in one repository. Administrators are among them, whatever they were given. */
export interface RepositoryGrants {
  grants: (Given & Pick<Member, "user" | "display_name" | "username" | "kind" | "role" | "active">)[];
  next: string | null;
}

export interface Invitation {
  id: string;
  email: string | null;
  /** GitHub's number of the one account that can use it. */
  github_account: string | null;
  role: Role | null;
  expires_ms: number;
  state: "pending" | "redeemed" | "revoked" | "expired";
  /** What it opens with the membership: every repository there is by then, or `count` that were named, here the first of them. */
  repositories: { all: boolean; count: number; names: string[]; access: Access[] } | null;
}

export interface Invitations {
  invitations: Invitation[];
}

/** `not_author`: an administrator who did not cause the run. */
export type SecretApproval = "none" | "admins" | "not_author";

export interface Secret {
  id: string;
  tenant: string;
  repo: string | null;
  name: string;
  /** What a change must name, so that two people cannot overwrite each other unseen. */
  version: number;
  active: boolean;
  /** An organization's own: `all` goes to every repository, also one added later. Null for a repository's. */
  repositories: "all" | "chosen" | null;
  /** Whose approval a job needs before it gets it, whatever its pipeline says. */
  approval: SecretApproval;
  created_ms: number;
  updated_ms: number;
  /** Who set the version that is there now; null when that is not recorded. */
  updated_by: string | null;
  /** When a job last got it; null for never. */
  last_used_ms: number | null;
  /** GitHub's number of the workflow run that brought this version; null when somebody wrote it. */
  actions_run: string | null;
}

/** One time that a workflow run brings secrets from GitHub Actions. */
export interface ActionsImport {
  id: string;
  state: "open" | "expired" | "ended" | "delivered";
  /** The only branch a run may be of. */
  branch: string;
  /** The only commit a run may be of. Until it is known, none is accepted. */
  commit: string | null;
  names: string[];
  environment: string | null;
  runner: string | null;
  replace: boolean;
  bind: boolean;
  opened_by: string;
  opened_ms: number;
  expires_ms: number;
  /** What became of each name; values are told nowhere. */
  delivered: { at_ms: number; run: string; attempt: number; names: { name: string; result: string; message: string }[] } | null;
  /** While it is open, for who may write the secrets. */
  workflow?: { path: string; text: string };
}

export interface ActionsImports {
  /** GitHub's number of the repository. */
  github_id: number | null;
  /** Why a run on a machine of GitHub's could bring nothing. */
  refused: { reason: string; message: string } | null;
  imports: ActionsImport[];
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
  /** The organization's secrets for all repositories: every job here gets one that it names. */
  from_organization: string[];
  next: string | null;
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
  remote_cache: number;
  worker_cache: number;
  /** The classes the quota counts. */
  counted: ("artifacts" | "uploads" | "logs")[];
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

/** Logs or artifacts that somebody has deleted before their time. */
export interface Cleanup {
  id: string;
  kind: "logs" | "artifacts";
  /** Null for every repository. */
  repo: string | null;
  before_ms: number;
  by: DeletedBy;
  created_ms: number;
  /** Until then nothing is deleted. */
  starts_ms: number;
  state: "open" | "done" | "called_off";
  /** Deleted so far. */
  items: number;
  bytes: number;
  ended_ms: number | null;
}

/** A shorter time that is confirmed and does not hold yet. */
export interface WaitingRetention {
  kind: Cleanup["kind"];
  /** Null for the time from above. */
  retention_ms: number | null;
  starts_ms: number;
}

/** What a clean-up or a shorter time would delete now. `repos` are organizations when it is about the whole platform. */
export interface CleanupPreview {
  kind: Cleanup["kind"];
  before_ms: number;
  items: number;
  /** Of artifacts the most that can come free: what two of them share goes with the last. */
  bytes: number;
  runs: number;
  /** Old enough, and kept because something is pinned. */
  pinned: number;
  oldest_ms: number | null;
  newest_ms: number | null;
  repos: { name: string; items: number; bytes: number }[];
  more_repos: number;
}

export interface Storage {
  /** The newest first. */
  cleanups: Cleanup[];
  waiting: WaitingRetention[];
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
    /** Null in the shared cache: not measured since the controller started. */
    usage: { artifact_bytes: number; log_bytes: number; shared_cache_bytes: number | null };
    policy: StoragePolicy;
    effective: StorageLimits;
    waiting: WaitingRetention[];
  }[];
}

export interface RunnerMode {
  enabled: boolean;
  /** The labels a workflow may name in `runs-on`. */
  classes: string[];
  /** GitHub App permissions its installations still lack. */
  missing: string[];
}

/** The answer to turning runner mode on or off. */
export interface RunnerSwitched {
  enabled: boolean;
  /** Remotes whose jobs are not served, because GitHub does not call the repository private. */
  refused: string[];
}

export interface OrganizationAudit {
  events: {
    seq: number;
    at_ms: number;
    action: string;
    target: string | null;
    actor: string | null;
    via: string;
    client: string | null;
    /** Of an import of secrets: the names asked for, or those that were stored, and the run on GitHub that brought them. */
    details: { repository: string; names: string[] | null; run: string | null } | null;
  }[];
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
  installation_binding: "super_admin_only" | "tenant_admins";
}

/** The deployment's settings that take effect without a restart. */
export interface PlatformSettings {
  placement_order: "fastest" | "priority";
  source_destinations: string[];
  /** "example.com=acme", or a domain whose organization is named after it. */
  auto_join: string[];
  runners: { classes: string[]; group_id: number };
  backup: { interval_secs: number; keep: number };
  updates: Pick<Updates, "mode" | "from_hour" | "to_hour">;
  storage: {
    /** 0 is no limit. */
    quota_bytes: number;
    /** Null follows the size of the disk, 0 is no limit. */
    tenant_quota_bytes: number | null;
    personal_quota_bytes: number | null;
    soft_percent: number;
    hard_percent: number;
    log_retention_secs: number;
    artifact_retention_secs: number;
    run_artifact_bytes: number;
    source_fetch_bytes: number;
  };
}

export interface Settings {
  waiting: WaitingRetention[];
  settings: PlatformSettings;
  defaults: PlatformSettings;
  /** What a quota of null means on this disk. */
  sized: { tenant_quota_bytes: number; personal_quota_bytes: number };
}

/** What an organization is sure of on every worker of a pool. */
export interface Share {
  cpu_millis: number;
  memory_bytes: number;
  disk_bytes: number;
}

export interface Pool {
  id: string;
  name: string;
  kind: "shared" | "dedicated";
  owner: string | null;
  grants: string[];
  /** By organization: everybody in `grants` has one, or nobody has. */
  shares: Record<string, Share>;
  /** What the jobs of one repository may hold together of each worker; 100 is no bound. */
  hold_percent: number;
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
  /** When nothing new starts any more at the rate of the last days. Null when it does not fill within 90 days, or not enough was measured. */
  forecast: { full_ms: number; bytes_per_day: number; since_ms: number } | null;
  stored_bytes: number;
  classes: StorageClasses;
  /** Null when none are configured. The size is null until the first backup since the start, the disk where it cannot be told. */
  backups: { bytes: number | null; same_disk: boolean | null } | null;
  removed: { artifacts: number; logs: number; objects: number; bytes: number };
  quota_bytes: number;
  tenant_quota_bytes: number;
  personal_quota_bytes: number;
  soft_percent: number;
  hard_percent: number;
  log_retention_ms: number;
  artifact_retention_ms: number;
  run_artifact_bytes: number;
  artifact_classes: { default_class: string; classes: { name: string; max_age_ms: number; weight: number }[] };
}

/** What takes the room on the controller, the largest first. */
export interface StorageUsers {
  /** Organizations that store something and are not listed. */
  more: number;
  tenants: { id: string; slug: string; kind: Tenant["kind"]; active: boolean; logs: number; artifacts: number; uploads: number; shared_cache: number }[];
}

export interface StorageOfRepositories {
  cleanups: Cleanup[];
  repos: { id: string; name: string; logs: number; artifacts: number; shared_cache: number | null }[];
}

/** What became of the backups of one kind since the controller started, without those the command made. */
export interface PastBackups {
  last_success_ms: number | null;
  last_backup: {
    id: string;
    took_ms: number;
    metadata_bytes: number;
    objects: number;
    objects_copied: number;
    object_bytes_copied: number;
    /** Objects that were damaged or gone on the controller, so this backup lacks them. */
    objects_corrupt: number;
    objects_missing: number;
    log_bytes_copied: number;
    /** Other accounts of that machine can read the directory. */
    target_open_to_others: boolean;
  } | null;
  last_failure_ms: number | null;
  last_failure: string | null;
}

export interface Backups {
  configured: boolean;
  scheduler?: {
    target: string;
    interval_secs: number;
    keep: number;
    running: boolean;
    stored_bytes: number | null;
    same_disk: boolean | null;
    schedule: PastBackups;
    by_hand: PastBackups;
  };
  backups: {
    id: string;
    /** The newest 3 of these stay, beside those of the schedule. */
    by_hand: boolean;
    started_ms: number;
    took_ms: number;
    schema: number;
    version: string;
    metadata_bytes: number;
    objects: number;
    /** It holds sealed values, which only the master key named by one of `key_ids` opens. */
    key_required: boolean;
    key_ids: number[];
  }[];
}

/** The last warnings and errors of the controller's process, the newest first. A start empties it. */
export interface ServiceLog {
  started_ms: number;
  /** Entries it keeps. */
  most: number;
  entries: { level: "error" | "warning"; event: string; text: string; first_ms: number; last_ms: number; times: number }[];
}

export interface PlatformAudit {
  events: { seq: number; at_ms: number; event: string; actor: string | null; /** Names are null once what they name is gone. */ actor_name: string | null; /** An account, an organization, a pool or a worker. */ subject: string | null; subject_name: string | null; host_local: boolean; detail: string | null }[];
  next: number | null;
}

/** `egress`: jobs may use the network, and the worker has the label `egress`. */
export type JobNetwork = "none" | "egress";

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
  /** People other than its operator can get root on the machine, so it keeps nothing readable between jobs. */
  exposed: boolean;
  reported: HostSize;
  effective: HostSize;
  reserved: HostSize;
  /** What a job asks for that names no resources. */
  usual_job: HostSize;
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
  /** Images it needs beside those that jobs name, for Docker or for GitHub's runner, and could not fetch or prepare at its last try. */
  missing_images: string[];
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

/** The product key for the Windows images. The key itself never comes back. */
export interface Windows {
  /** As Windows names them. */
  editions: string[];
  key: { edition: string; ends_in: string; /** Null from the command line of the controller's machine. */ by: string | null; set_ms: number } | null;
  images: WindowsImage[];
}

export type WindowsLicence = { state: "trial"; ends_ms: number } | { state: "activated"; edition: string; /** Which kind of key it was, in Windows' words. */ channel: string } | { state: "refused"; reason: string; /** The worker keeps a copy that may be activated: going on with it uses no other activation. */ kept: boolean; /** Microsoft's service had an error, which says nothing about the key. */ service_error: boolean };

/** The image that a worker's Windows jobs start from. */
export interface WindowsImage {
  worker: string;
  worker_name: string;
  name: string;
  licence: WindowsLicence;
  /** Why it takes no jobs. */
  refusal: string | null;
  /** Why the last activation left the image as it was. */
  failed: string | null;
  said_ms: number;
  /** One that has not ended. */
  activation: { by: string | null; asked_ms: number; /** Whether the worker has the key. */ given: boolean } | null;
}

/** New releases of Sentinel, and how far this installation is with them. */
export interface Updates {
  installed: string;
  mode: "off" | "tell" | "auto";
  /** In the time of the controller's machine, for `auto`. The same hour twice is any hour. */
  from_hour: number;
  to_hour: number;
  /** What that machine's clock says, as "14:05". */
  clock: string | null;
  newest: {
    version: string;
    /** The day it was made on, as "2027-01-31". Its signature covers that, and not when it was published. */
    date: string;
    notes: string;
    published_ms: number | null;
    page: string | null;
    is_newer: boolean;
    /** It did not come up here, or somebody went back from it: it is not installed unasked. */
    avoided: boolean;
  } | null;
  checked_ms: number | null;
  check_error: string | null;
  checking: boolean;
  running: { version: string; by: string | null; since_ms: number; phase: "waiting" | "checking" | "downloading" | "installing" } | null;
  last: { version: string; phase: "done" | "refused" | "failed"; ended_ms: number; message: string } | null;
  /** The machine has what updates it. */
  able: boolean;
  /** The workers can check what this controller would give them. */
  workers_follow: boolean;
  /** Null where the installer did not put the controller, as in a container: it is not updated from here. */
  command: string | null;
  workers_command: string;
  workers: WorkerUpdate[];
}

export interface WorkerUpdate {
  id: string;
  name: string;
  version: string | null;
  state: "current" | "waits" | "drains" | "updates" | "failed" | "later" | "by_hand" | "unknown";
  detail: string | null;
  connected: boolean;
}
