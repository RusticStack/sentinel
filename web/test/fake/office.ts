/**
 * The part of the fake controller behind the pages about waiting work, machines, history, organizations and the
 * platform: what it holds, and the routes that read and change it.
 */
import type {
  Access,
  AdmissionPolicy,
  Applications,
  Backups,
  Enrollment,
  Host,
  Invitation,
  JobNetwork,
  Member,
  MemberAccess,
  Organization,
  OrganizationAudit,
  PlatformAudit,
  ServiceLog,
  Share,
  PlatformSettings,
  PlatformStorage,
  CleanupPreview,
  StorageOfRepositories,
  StorageUsers,
  PlatformTenant,
  Pool,
  RepositoryGrants,
  Role,
  RunnerMode,
  ActionsImport,
  ActionsImports,
  Secret,
  SecretBinding,
  Settings,
  Storage,
  StorageClasses,
  StorageLimits,
  StoragePolicy,
  WaitingRetention,
  Updates,
  Windows,
  WorkerSetup,
} from "../../src/api/administration.ts";
import { workflowRoute, workflows } from "./workflows.ts";
import { createFrom, installationRoute, type Reply, sourceRoute, type Sources, sources } from "./sources.ts";
import type { RepositoryBound, Workflows } from "../../src/api/sources.ts";
import type { Grant } from "../../src/api/types.ts";
import type { Comparison, Durations, FlakyTests, JobDurations, QueuedJob, RepositoryMatch, RepositorySync, Sample, Sync, Worker, WorkerJob } from "../../src/api/work.ts";
import { unproven } from "./account.ts";
import { attemptId, FAILED, FAILED_ATTEMPT, jobId, LIVE, PASSED, runId, type World } from "./data.ts";
import { comparisonOf, durationsOf } from "./history.ts";
import { hostOf, ownPart, wholeWorker } from "./reads.ts";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const GIB = 2 ** 30;
const NOTHING = { cpu_millis: 0, memory_bytes: 0, disk_bytes: 0 };
const id = (prefix: string, n: number) => `${prefix}_019b4c7e-${String(n).padStart(4, "0")}-4000-8000-${String(n * 6151).padStart(12, "0")}`;

export const REMOTE_WORKER = id("wrk", 1);
export const DRAINING_WORKER = id("wrk", 2);
export const ARM_WORKER = id("wrk", 3);
export const HIDDEN_WORKER = id("wrk", 4);
export const RUI = id("usr", 2);
export const BOT = id("usr", 7);
export const NEWCOMER = id("usr", 42);

export interface Office {
  queue: Record<string, { jobs: QueuedJob[]; total: number; paused: string | null }>;
  pools: Pool[];
  /** What a repository may hold, by its name, where it has a value of its own. */
  bounds: Record<string, number | null>;
  workers: (Worker & { pool: string })[];
  hosts: Host[];
  setup: WorkerSetup;
  enrollments: Enrollment[];
  members: Record<string, Member[]>;
  invitations: Invitation[];
  /** What the controller does with an invitation: send it, or give out its link. */
  mail: boolean;
  /** Of addresses whose people join acme by themselves. */
  domains: string[];
  settings: Record<string, Omit<Organization, "role">>;
  sources: Sources;
  secrets: Record<string, Secret[]>;
  /** What workflow runs of a repository bring from GitHub Actions. */
  imports: Record<string, ActionsImport[]>;
  allowed: Record<string, string[]>;
  bindings: SecretBinding[];
  grants: Record<string, Grant[]>;
  /** What was given in each repository. */
  given: Record<string, { user: string; access: Access[] }[]>;
  storage: Storage;
  runner: RunnerMode;
  /** Of every repository of GitHub alike. */
  workflows: Workflows;
  sync: RepositorySync[];
  refusals: NonNullable<Sync["refusals"]>;
  activity: OrganizationAudit["events"];
  tenants: PlatformTenant[];
  applications: Applications["pending"];
  policy: AdmissionPolicy;
  /** Its Git servers are those of `sources`. */
  deployment: PlatformSettings;
  /** Shorter times of the platform that do not hold yet. */
  waiting: WaitingRetention[];
  platformStorage: PlatformStorage;
  backups: Backups;
  windows: Windows;
  updates: Updates;
  audit: PlatformAudit["events"];
  serviceLog: ServiceLog;
  flaky: FlakyTests;
  matches: RepositoryMatch[];
  /** What the newest enrollment says about the network of jobs. */
  network: JobNetwork;
  /** What a worker ran, where a test says so. */
  ran: Record<string, WorkerJob[]>;
  /** What jobs of organizations that the reader does not belong to hold on each worker. */
  elsewhere: Record<string, { cpu_millis: number; memory_bytes: number }[]>;
  /** Bodies of changes in the order they came, for tests to look at. */
  changes: { method: string; path: string; body: unknown; headers: Record<string, string | undefined> }[];
}

const limits = (over: Partial<StorageLimits> = {}): StorageLimits => ({
  tenant_quota_bytes: 100 * GIB,
  repo_quota_bytes: 0,
  log_retention_ms: 14 * DAY,
  artifact_retention_ms: 90 * DAY,
  soft_percent: 80,
  hard_percent: 100,
  ...over,
});
const NOTHING_SET: StoragePolicy = { quota_bytes: null, log_retention_ms: null, artifact_retention_ms: null, soft_percent: null, hard_percent: null };

export function office(now = Date.now()): Office {
  const member = (n: number, username: string | null, display_name: string, role: Member["role"], extra: Partial<Member> = {}): Member => ({
    user: id("usr", n),
    display_name,
    username,
    kind: "person",
    role,
    active: true,
    source: "app",
    synced_ms: null,
    last_here: extra.kind === "service" ? null : new Date(now - n * DAY).toISOString().slice(0, 10),
    second_factor: extra.kind === "service" ? null : n < 3,
    ...extra,
  });
  const secret = (n: number, name: string, repo: string | null, version = 1, active = true): Secret => ({
    id: id("sec", n),
    tenant: "ten_1",
    repo,
    name,
    version,
    repositories: repo ? null : "chosen",
    approval: "none",
    active,
    created_ms: now - 90 * DAY,
    updated_ms: now - n * 9 * DAY,
    updated_by: n % 2 ? "Dana Okafor" : "Rui Tavares",
    last_used_ms: active ? now - n * 5 * 3_600_000 : null,
    actions_run: null,
  });
  const waits = (n: number, name: string, run: string, repo: string, seconds: number, reason: QueuedJob["reason"]): QueuedJob => ({ job: jobId(n), name, run, repo, age_ms: seconds * 1000, reason });
  // What a worker holds and has free is worked out from its jobs, when it is read.
  const worker = (n: number, name: string, pool: string, cpu: number, memory: number, extra: Partial<Worker> = {}): Worker & { pool: string } => ({
    id: id("wrk", n),
    name,
    pool,
    arch: "x86_64",
    protocol: 12,
    software: "sentinel 0.2.0",
    connected: true,
    last_seen_ms: now - 4000,
    transport: { reconnects: 1, bytes_in: 4.1 * GIB, bytes_out: 22.7 * GIB, rtt_ns: 18_400_000 },
    draining: false,
    exposed: false,
    labels: ["linux", "large"],
    held_attempts: 0,
    held: NOTHING,
    capacity: { cpu_millis: cpu * 1000, memory_bytes: memory * GIB, disk_bytes: 400 * GIB },
    cache_bytes: 61 * GIB,
    ...extra,
  });
  const host = (from: { id: string; name: string; arch: string; software: string | null; connected: boolean; last_seen_ms: number | null }, pool: string, cpu: number, memory: number, extra: Partial<Host> = {}): Host => {
    const size = { cpu_millis: cpu * 1000, memory_bytes: memory * GIB, disk_bytes: 400 * GIB };
    return {
      id: from.id,
      pool,
      name: from.name,
      arch: from.arch,
      enrolled_ms: now - 40 * DAY,
      last_seen_ms: from.last_seen_ms,
      connected: from.connected,
      ready: from.connected,
      source: from.connected ? "203.0.113.24" : null,
      missing_images: [],
      isolation: ["container", "microvm"],
      software: from.software,
      outdated: false,
      uninstall_requested_ms: null,
      host: {
        approved: { cpu_millis: null, memory_bytes: null, disk_bytes: null, priority: 0 },
        exposed: false,
        reported: size,
        effective: size,
        reserved: NOTHING,
        usual_job: { cpu_millis: 2000, memory_bytes: 4 * GIB, disk_bytes: 10 * GIB },
        over_cap: { over: false, cpu_millis: 0, memory_bytes: 0, disk_bytes: 0 },
      },
      ...extra,
    };
  };
  const workers = [
    worker(1, "build-1", "pool_shared", 16, 64),
    worker(2, "build-2", "pool_shared", 16, 64, { draining: true, draining_since_ms: now - HOUR }),
    worker(3, "arm-1", "pool_acme", 8, 16, { arch: "aarch64", connected: false, last_seen_ms: now - 5 * HOUR, transport: null, labels: [], software: "sentinel 0.1.9" }),
  ];
  const hidden = { id: id("wrk", 4), name: "spare-1", arch: "x86_64", software: "sentinel 0.1.9", connected: true, last_seen_ms: now - 2000 };

  const classes: StorageClasses = { artifacts: 61 * GIB, uploads: 0.4 * GIB, logs: 9.2 * GIB, remote_cache: 12 * GIB, worker_cache: 61 * GIB, counted: ["artifacts", "uploads", "logs"] };
  const tenant = (slug: string, kind: PlatformTenant["kind"], members: number, used: number, extra: Partial<PlatformTenant> = {}): PlatformTenant => ({
    id: `ten_${slug}`,
    slug,
    kind,
    active: true,
    created_ms: now - 200 * DAY,
    members,
    usage_bytes: used * GIB,
    quota_bytes: 100 * GIB,
    quota_set: false,
    log_retention_ms: null,
    artifact_retention_ms: null,
    used_percent: used,
    state: used >= 100 ? "hard" : used >= 80 ? "soft" : "ok",
    soft_limit_bytes: 80 * GIB,
    hard_limit_bytes: 100 * GIB,
    ...extra,
  });

  return {
    queue: {
      acme: {
        jobs: [
          waits(42, "lint", runId(4), "repo_web", 50, { code: "no_matching_worker", cpu_millis: 32_000, memory_bytes: 16 * GIB, cpu_short: 16_000, memory_short: 0, closest: { id: id("wrk", 1), name: "build-1", cpu_millis: 16_000, memory_bytes: 64 * GIB }, text: "no worker is large enough for 32 cores and 16 GiB of memory; the closest, build-1, has 16 cores and 64 GiB" }),
          waits(41, "test", runId(4), "repo_web", 50, { code: "dependency", text: "other jobs of the run have to end first" }),
          waits(3, "end-to-end", runId(4), "repo_web", 50, { code: "dependency", text: "other jobs of the run have to end first" }),
          waits(13, "build", LIVE, "repo_app", 95, { code: "capacity", text: "the workers that could run it are busy" }),
          waits(14, "deploy-to-staging-environment", LIVE, "repo_app", 95, { code: "dependency", text: "other jobs of the run have to end first" }),
          waits(6, "apply", runId(12), "repo_infra", 41, { code: "resource_lock", resource: "staging-database", text: "another job is using staging-database" }),
        ],
        total: 6,
        paused: null,
      },
      dana: { jobs: [], total: 0, paused: null },
    },
    bounds: {},
    pools: [
      { id: "pool_shared", name: "default", kind: "shared", owner: null, grants: ["acme", "dana"], shares: {}, hold_percent: 67, workers: 2 },
      { id: "pool_acme", name: "acme-arm", kind: "dedicated", owner: "acme", grants: [], shares: {}, hold_percent: 67, workers: 1 },
      { id: "pool_spare", name: "spare", kind: "shared", owner: null, grants: [], shares: {}, hold_percent: 100, workers: 1 },
    ],
    workers,
    hosts: [
      ...workers.map((each) => host(each, each.pool, each.capacity!.cpu_millis / 1000, each.capacity!.memory_bytes / GIB)),
      host(hidden, "pool_spare", 32, 128, { outdated: true, isolation: ["container"] }),
    ],
    setup: { ready: true, problems: [], address: "ci.example.test:7443", private: false, version: "0.2.0", archs: ["x86_64", "aarch64"], listen: "0.0.0.0:7443", script: null, upgrade_command: "sudo sentinel-worker upgrade", addresses: [{ address: "100.101.7.2", interface: "tailscale0", network: "tailscale" }, { address: "203.0.113.5", interface: "eth0", network: "public" }] },
    enrollments: [],
    members: {
      acme: [
        { ...member(1, "dana", "Dana Okafor", "admin"), user: "usr_1" },
        member(2, "rui", "Rui Tavares", "operator"),
        member(3, null, "Mina Haddad", "reader"),
        member(4, "old-colleague", "Former Colleague", "reader", { active: false }),
        member(7, null, "release-bot", "operator", { kind: "service" }),
      ],
      dana: [{ ...member(1, "dana", "Dana Okafor", "admin"), user: "usr_1" }],
    },
    invitations: [
      { id: id("inv", 1), email: "new.colleague@example.test", github_account: null, role: "operator", expires_ms: now + 5 * DAY, state: "pending", repositories: { all: false, count: 2, names: ["app", "docs"], access: ["read", "run"] } },
      { id: id("inv", 2), email: "mina@example.test", github_account: null, role: "reader", expires_ms: now - 20 * DAY, state: "redeemed", repositories: { all: true, count: 0, names: [], access: ["read"] } },
      { id: id("inv", 4), email: null, github_account: "6161", role: "operator", expires_ms: now - 10 * DAY, state: "expired", repositories: null },
      { id: id("inv", 5), email: null, github_account: null, role: "operator", expires_ms: now - 15 * DAY, state: "revoked", repositories: null },
      { id: id("inv", 3), email: "typo@example.test", github_account: null, role: "reader", expires_ms: now - 30 * DAY, state: "expired", repositories: null },
    ],
    mail: false,
    domains: [],
    settings: {
      acme: { slug: "acme", kind: "organization", membership: "app", github_installation: false, created_ms: now - 200 * DAY },
      dana: { slug: "dana", kind: "personal", membership: "app", github_installation: false, created_ms: now - 190 * DAY },
    },
    sources: sources(now),
    secrets: {
      "": [secret(1, "NPM_TOKEN", null, 4), secret(2, "REGISTRY_LOGIN", null)],
      app: [{ ...secret(5, "CARGO_TOKEN", "repo_app"), actions_run: "16123456789" }, secret(3, "DEPLOY_KEY", "repo_app", 2), secret(4, "OLD_TOKEN", "repo_app", 6, false)],
    },
    imports: {},
    allowed: { NPM_TOKEN: ["app"], REGISTRY_LOGIN: [] },
    bindings: [{ repo: "repo_app", job: "deploy-to-staging-environment", step: "", name: "DEPLOY_KEY", secret: id("sec", 3), override_tenant: false }],
    grants: {
      [BOT]: [
        { id: id("grt", 1), user: BOT, client_id: "service", kind: "service", scope: "runs:read runs:write logs:read", tenant: "ten_1", repo: "repo_app", name: "release machine", created_ms: now - 20 * DAY, expires_ms: now + 10 * DAY, last_used_ms: now - 2 * HOUR, revoked: false },
        { id: id("grt", 2), user: BOT, client_id: "service", kind: "service", scope: "runs:read", tenant: "ten_1", repo: null, name: "old laptop", created_ms: now - 80 * DAY, expires_ms: now + 3 * DAY, last_used_ms: null, revoked: true },
      ],
    },
    given: { app: [{ user: BOT, access: ["read", "run"] }] },
    storage: {
      cleanups: [
        { id: id("cln", 1), kind: "logs", repo: null, before_ms: now - 41 * DAY, by: { name: "Dana Okafor", platform: false }, created_ms: now - 11 * DAY, starts_ms: now - 11 * DAY + 600_000, state: "done", items: 1840, bytes: 5.1 * GIB, ended_ms: now - 11 * DAY + 660_000 },
        { id: id("cln", 2), kind: "artifacts", repo: "app", before_ms: now - 70 * DAY, by: { name: null, platform: true }, created_ms: now - 40 * DAY, starts_ms: now - 40 * DAY + 600_000, state: "called_off", items: 0, bytes: 0, ended_ms: now - 40 * DAY + 120_000 },
      ],
      waiting: [],
      usage: { object_bytes: 61.4 * GIB, log_bytes: 9.2 * GIB },
      classes,
      policy: NOTHING_SET,
      effective: limits(),
      thresholds: { state: "ok", soft_limit_bytes: 80 * GIB, hard_limit_bytes: 100 * GIB },
      trend: Array.from({ length: 30 }, (_, i) => ({ day: 20_800 - i, taken_ms: now - i * DAY, stored_bytes: (70.6 - i * 1.1 + (i % 6) * 1.7) * GIB, classes })),
      largest: [
        { id: "artf_1", name: "release-binaries", class: "report", repo: "app", bytes: 2.4 * GIB, expires_ms: now + 60 * DAY, pinned: true },
        { id: "artf_2", name: "browser-traces", class: "report", repo: "storefront-web", bytes: 1.1 * GIB, expires_ms: now + 3 * DAY, pinned: false },
      ],
      expiring: { window_ms: 7 * DAY, artifact_bytes: 4.2 * GIB, artifacts: 18, log_bytes: 0.8 * GIB, logs: 211, soonest: [{ id: "artf_2", name: "browser-traces", class: "report", repo: "storefront-web", bytes: 1.1 * GIB, expires_ms: now + 3 * DAY, pinned: false }] },
      notice: null,
      repos: [
        { id: "repo_app", name: "app", usage: { artifact_bytes: 40 * GIB, log_bytes: 7 * GIB, shared_cache_bytes: 6.2 * GIB }, policy: { ...NOTHING_SET, quota_bytes: 50 * GIB }, effective: limits({ repo_quota_bytes: 50 * GIB }), waiting: [] },
        { id: "repo_web", name: "storefront-web", usage: { artifact_bytes: 21 * GIB, log_bytes: 2 * GIB, shared_cache_bytes: 1.9 * GIB }, policy: NOTHING_SET, effective: limits(), waiting: [] },
        { id: "repo_infra", name: "infrastructure", usage: { artifact_bytes: 0, log_bytes: 0.2 * GIB, shared_cache_bytes: 0 }, policy: NOTHING_SET, effective: limits(), waiting: [] },
      ],
    },
    runner: { enabled: false, classes: ["sentinel-4vcpu-ubuntu-2404", "sentinel-8vcpu-ubuntu-2404-arm"], missing: [] },
    workflows: workflows(),
    sync: [
      { id: "repo_app", name: "app", pending: 0, oldest_pending_ms: null, refused: 0, last_refused_ms: null, last_published_ms: now - 26 * 60_000, open_deliveries: 0, oldest_delivery_ms: null },
      { id: "repo_web", name: "storefront-web", pending: 3, oldest_pending_ms: now - 9 * 60_000, refused: 1, last_refused_ms: now - 2 * HOUR, last_published_ms: now - HOUR, open_deliveries: 1, oldest_delivery_ms: now - 4000 },
      { id: "repo_infra", name: "infrastructure", pending: 0, oldest_pending_ms: null, refused: 0, last_refused_ms: null, last_published_ms: null, open_deliveries: 0, oldest_delivery_ms: null },
    ],
    refusals: [{ repository: { id: "repo_web", name: "storefront-web" }, run: FAILED, job: id("job", 22), check: "sentinel / test", reason: "Resource not accessible by integration", at_ms: now - 2 * HOUR }],
    activity: Array.from({ length: 60 }, (_, i): OrganizationAudit["events"][number] => i === 4 ? { seq: 56, at_ms: now - 28 * HOUR, action: "deliver_import", target: id("imp", 1), actor: "usr_1", via: "actions_run", client: null, details: { repository: "app", names: ["CARGO_TOKEN", "SENTRY_DSN"], run: "16123456789" } } : ({
      seq: 60 - i,
      at_ms: now - i * 7 * HOUR,
      action: i % 3 ? "rerun_job" : "cancel_run",
      target: i % 3 ? id("job", 22) : FAILED,
      actor: i % 4 === 3 ? null : i % 8 === 5 ? id("usr", 99) : i % 2 ? id("usr", 2) : "usr_1",
      via: i % 4 === 3 ? "host_local" : "session",
      client: null,
      details: null,
    })),
    tenants: [
      tenant("acme", "organization", 5, 71),
      tenant("dana", "personal", 1, 0.2, { quota_bytes: 10 * GIB, used_percent: 2 }),
      tenant("northwind", "organization", 14, 91),
      tenant("old-project", "organization", 0, 12, { active: false }),
      tenant("research", "organization", 3, 240, { quota_bytes: 0, quota_set: true, used_percent: null, state: "ok" }),
    ],
    applications: [
      { user: id("usr", 51), display_name: "Ines Carvalho", email: "ines@example.test", email_verified: true, applied_ms: now - 2 * DAY },
      { user: id("usr", 52), display_name: "Somebody Unknown", email: "ceo@example.test", email_verified: false, applied_ms: now - 3 * HOUR },
    ],
    policy: { registration: "invite_only", installation_binding: "super_admin_only" },
    waiting: [],
    deployment: {
      ...DEFAULTS,
      auto_join: ["example.test=acme", "partner.example"],
      runners: { classes: ["sentinel-4vcpu-ubuntu-2404", "sentinel-8vcpu-ubuntu-2404-arm"], group_id: 1 },
      backup: { interval_secs: 21_600, keep: 14 },
    },
    platformStorage: {
      filesystem_bytes: 1800 * GIB,
      free_bytes: 1210 * GIB,
      metadata_bytes: 1.4 * GIB,
      admission_open: true,
      inflight_bytes: 0,
      watermarks: { reserve_bytes: 5 * GIB, configured_reserve_bytes: 5 * GIB, low_watermark_bytes: 20 * GIB, high_watermark_bytes: 30 * GIB, log_floor_bytes: 2 * GIB },
      forecast: { full_ms: now + 41.5 * DAY, bytes_per_day: 28 * GIB, since_ms: now - 7 * DAY },
      stored_bytes: 414 * GIB,
      classes: { ...classes, artifacts: 352 * GIB, uploads: 0.6 * GIB, logs: 61.4 * GIB, remote_cache: 38 * GIB, worker_cache: 0 },
      backups: { bytes: 96 * GIB, same_disk: false },
      removed: { artifacts: 1204, logs: 8810, objects: 9022, bytes: 188 * GIB },
      quota_bytes: 0,
      tenant_quota_bytes: 100 * GIB,
      personal_quota_bytes: 10 * GIB,
      soft_percent: 80,
      hard_percent: 100,
      log_retention_ms: 14 * DAY,
      artifact_retention_ms: 90 * DAY,
      run_artifact_bytes: 4 * GIB,
      artifact_classes: { default_class: "standard", classes: [{ name: "long", max_age_ms: 90 * DAY, weight: 1 }, { name: "standard", max_age_ms: 30 * DAY, weight: 1 }] },
    },
    windows: { editions: ["ServerStandard", "ServerDatacenter"], key: { edition: "ServerDatacenter", ends_in: "EEE12", by: "Dana Reyes", set_ms: now - 3 * DAY },
      images: [
        { worker: id("wrk", 1), worker_name: "build-1", name: "server-2025", licence: { state: "trial", ends_ms: now + 171.5 * DAY }, refusal: "it is an evaluation, and this worker does not take jobs on one", failed: null, said_ms: now - 20_000, activation: null },
        { worker: id("wrk", 2), worker_name: "build-2", name: "server-2025", licence: { state: "activated", edition: "ServerDatacenter", channel: "Volume:MAK" }, refusal: null, failed: null, said_ms: now - 20_000, activation: null },
      ],
    },
    updates: {
      installed: "0.2.0",
      mode: "tell",
      from_hour: 0,
      to_hour: 0,
      clock: "14:05",
      newest: {
        version: "0.3.0",
        date: new Date(now - 2 * DAY).toISOString().slice(0, 10),
        notes: "### Faster\n\n- A job starts while the last image is still unpacked.\n- Logs of finished runs open at once.\n\n### Fixed\n\n- A worker that lost its network for a minute keeps its jobs.",
        published_ms: now - 2 * DAY,
        page: "https://github.com/account/sentinel/releases/tag/v0.3.0",
        is_newer: true,
        avoided: false,
      },
      checked_ms: now - 2 * HOUR,
      check_error: null,
      checking: false,
      running: null,
      last: { version: "0.2.0", phase: "done", ended_ms: now - 12 * DAY, message: "" },
      able: true,
      workers_follow: true,
      command: "sudo sentinel server update",
      workers_command: "sudo sentinel-worker upgrade",
      workers: [
        { id: id("wrk", 1), name: "build-1", version: "0.2.0", state: "current", detail: null, connected: true },
        { id: id("wrk", 2), name: "build-2", version: "0.2.0", state: "current", detail: null, connected: true },
        { id: id("wrk", 3), name: "arm-1", version: "0.1.9", state: "waits", detail: null, connected: false },
        { id: id("wrk", 4), name: "spare-1", version: "0.1.7", state: "by_hand", detail: null, connected: true },
      ],
    },
    backups: {
      configured: true,
      scheduler: { target: "/mnt/backup/sentinel", interval_secs: 21_600, keep: 14, running: false, stored_bytes: 96 * GIB, same_disk: false, schedule: { last_success_ms: now - 3 * HOUR, last_backup: { id: "2026-12-24T0600Z", took_ms: 41_000, metadata_bytes: 1.4 * GIB, objects: 48_112, objects_copied: 611, object_bytes_copied: 3.1 * GIB, objects_corrupt: 0, objects_missing: 0, log_bytes_copied: 0.2 * GIB, target_open_to_others: false }, last_failure_ms: null, last_failure: null }, by_hand: { last_success_ms: null, last_backup: null, last_failure_ms: null, last_failure: null } },
      backups: [0, 0.4, 1, 2].map((n) => ({ by_hand: n === 0.4, id: `2026-12-2${4 - Math.ceil(n)}T0${n === 0.4 ? 9 : 6}00Z`, started_ms: now - (3 + n * 6) * HOUR, took_ms: 41_000 + n * 900, schema: 1, version: "0.2.0", metadata_bytes: 1.4 * GIB, objects: 48_112 - n * 400, key_required: true, key_ids: [1] })),
    },
    serviceLog: {
      started_ms: now - 3 * DAY,
      most: 256,
      entries: [
        { level: "warning", event: "poll_failed", text: `repo=${id("repo", 4)} outcome=the server did not answer within 30 s`, first_ms: now - 9 * HOUR, last_ms: now - 4 * 60_000, times: 118 },
        { level: "warning", event: "mail_degraded", text: "queued mail is not moving; it waits until the fault is fixed or it expires (cause=sender_refused)", first_ms: now - 5 * HOUR, last_ms: now - 5 * HOUR, times: 1 },
        { level: "error", event: "github_app_credentials_unreadable", text: "master.key does not open every credential of a GitHub App; give it new ones with sentinel admin github add (github_app=48213 key=false)", first_ms: now - 3 * DAY, last_ms: now - 3 * DAY, times: 1 },
      ],
    },
    audit: Array.from({ length: 70 }, (_, i) => ({
      seq: 70 - i,
      at_ms: now - i * 3 * HOUR,
      event: ["session-created", "membership-set", "platform-override", "step-up-failed", "worker-enrollment-issued"][i % 5]!,
      actor: i % 6 === 5 ? null : "usr_1",
      actor_name: i % 6 === 5 ? null : "Dana Okafor",
      subject: [null, id("usr", 2), "ten_1", null, i % 2 ? "pool_shared" : "pool_gone"][i % 5]!,
      subject_name: [null, "Mina Park", "acme", null, i % 2 ? "default" : null][i % 5]!,
      host_local: i % 6 === 5,
      detail: i % 5 === 2 ? "covering for the administrator on leave" : null,
    })),
    flaky: {
      repository: "app",
      window: { days: 14, since_ms: now - 14 * DAY, rows: 9120, oldest_ms: now - 14 * DAY, newest_ms: now - HOUR },
      tests: [
        { identity: "a", suite: "intake", name: "delivery::tests::a_retry_starts_one_run", attempts: 92, failed: 11, passed: 81, skipped: 0, commits: 80, flakes: 9, rate_bps: 1125, last_failed_ms: now - 26 * 60_000 },
        { identity: "b", suite: null, name: "TestReconnect/with_a_very_long_subtest_name_that_does_not_break_anywhere_by_itself", attempts: 92, failed: 2, passed: 88, skipped: 2, commits: 80, flakes: 2, rate_bps: 250, last_failed_ms: now - 6 * DAY },
      ],
      broken: 1,
      truncated: false,
    },
    matches: Array.from({ length: 6 }, (_, i) => ({
      run: i < 4 ? FAILED : runId(9),
      number: i < 4 ? 898 : 891,
      job: "test",
      attempt: i < 4 ? FAILED_ATTEMPT : attemptId(91),
      seq: 20 + i,
      step: 1,
      stream: i === 3 ? ("stderr" as const) : ("stdout" as const),
      text: i === 3 ? "thread 'delivery::tests::a_retry_starts_one_run' panicked at crates/intake/src/delivery.rs:214:9:" : `test delivery::tests::a_retry_starts_one_run ... panicked (case ${i})`,
    })),
    network: "none",
    ran: {},
    elsewhere: { [REMOTE_WORKER]: [{ cpu_millis: 4000, memory_bytes: 8 * GIB }] },
    changes: [],
  };
}

type Send = (status: number, body: unknown) => void;
type Refuse = (status: number, code: string, message: string, details?: object) => void;

/** What was given, and what it comes to: a reader only reads, and an administrator needs nothing given. */
function comesTo(access: Access[], role: Role) {
  const may: Access[] = role === "admin" ? ["read", "run", "secrets"] : role === "reader" ? access.filter((each) => each === "read") : access;
  return { access, may, source: "app" as const };
}

function grantsOf(members: Member[], given: { user: string; access: Access[] }[]): RepositoryGrants["grants"] {
  return members.flatMap(({ user, display_name, username, kind, role, active }) => {
    const access = given.find((each) => each.user === user)?.access ?? [];
    return access.length || role === "admin" ? [{ user, display_name, username, kind, role, active, ...comesTo(access, role) }] : [];
  });
}

export interface Asked {
  method: string;
  parts: string[];
  query: URLSearchParams;
  body: any;
  headers: Record<string, string | undefined>;
  send: Send;
  refuse: Refuse;
}

/** Changes the controller makes only for somebody who proved again that it is them. */
const PRIVILEGED = [/\/service-accounts/, /worker-enrollments/, /\/admin\/workers\//, /\/(suspend|reactivate)$/, /\/admin\/(policy|settings|backups)$/, /\/github\/installations\//, /\/source(\/hook-token)?$/, /\/(pipeline|workflows)\/pull-request$/];

/** Answers a request about this part, or says that it is not for it. */
export function handle(state: World, it: Office, { method, parts, query, body, headers, send, refuse }: Asked): boolean {
  const [area = "", a = "", b = "", c = "", d = "", e = ""] = parts;
  const path = `/${parts.join("/")}`;
  const now = Date.now();
  const roleIn = (slug: string) => state.tenants.find((tenant) => tenant.slug === slug)?.role ?? null;
  const missing = () => (refuse(404, "not_found", "not found"), true);
  const denied = () => (refuse(403, "forbidden", "not permitted"), true);
  const ok = (value: unknown = { ok: true }, status = 200) => (send(status, value), true);
  const invalid = (message: string) => (refuse(400, "invalid_request", message), true);

  const answer = ({ status, body: said }: Reply) => (send(status, said), true);

  const change = method !== "GET";
  if (change) it.changes.push({ method, path, body, headers: { "if-match": headers["if-match"], "idempotency-key": headers["idempotency-key"] } });
  /** The refusal of a proof beside something final, or null. */
  const wrong = (name: string) => {
    const it = unproven(state.account.security, body?.proof, name);
    return it && (refuse(it.status, it.code, it.message, it.details), true);
  };
  const needsProof = change && !body?.proof && !(b && ["suspend", "uninstall"].includes(c)) && ((PRIVILEGED.some((each) => each.test(path)) && !(b === "github" && method === "PUT") && !(d === "source" && !e && method === "DELETE")) || (b === "repos" && !c && Boolean(body?.source)) || body?.role === "admin" || (area === "tenants" && state.me.super_admin && roleIn(a) !== "admin" && ["members", "invitations", "membership-source"].includes(b)));

  if (area === "queue" || (area === "workers" && !a)) {
    const slug = query.get("tenant")!;
    if (!roleIn(slug)) return missing();
    if (area === "queue") {
      const { jobs, total, paused } = it.queue[slug] ?? { jobs: [], total: 0, paused: null };
      // To a member these would tell of other organizations.
      const vague = new Set(["capacity", "fairness_hold", "locality_wait", "storage", "ready", "held_off"]);
      const told = state.me.super_admin ? jobs : jobs.map((job) => (vague.has(job.reason.code) ? { ...job, reason: { code: "free_worker", text: "waiting for a free worker" } } : job));
      return ok({ jobs: told, total, truncated: total > jobs.length, placement_paused: paused });
    }
    const pools = it.pools.filter((pool) => pool.owner === slug || pool.grants.includes(slug));
    const all = state.me.super_admin;
    return ok({
      pools: pools.map(({ id, name, kind }) => ({
        ...{ id, name, ...(all ? { kind } : {}) },
        workers: it.workers.filter(({ pool }) => pool === id).map((each) => (all ? wholeWorker(state, it, each) : ownPart(state, it, each, slug))),
      })),
    });
  }
  if (area === "workers" && (b === "drain" || b === "undrain")) {
    if (!state.me.super_admin) return denied();
    const worker = it.workers.find((each) => each.id === a);
    if (!worker) return missing();
    worker.draining = b === "drain";
    if (!worker.draining) delete worker.held_off_until_ms;
    return ok({ worker: a, draining: worker.draining });
  }
  if (area === "grants" && method === "DELETE") {
    const grant = Object.values(it.grants).flat().find((each) => each.id === a);
    if (!grant) return missing();
    grant.revoked = true;
    return ok({ grant: a, revoked: true });
  }

  if (area === "admin") {
    if (!state.me.super_admin) return denied();
    if (needsProof && !state.me.stepped_up) return refuse(403, "forbidden", "step-up required", { step_up: true }), true;
    return platform();
  }
  if (area !== "tenants") return false;
  // The repository list, a repository's runs and stored objects are the other part's.
  if (b === "objects" || (b === "repos" && !change && (!c || d === "runs"))) return false;
  const settings = it.settings[a];
  if (!settings || !(roleIn(a) || state.me.super_admin)) return missing();
  const admin = roleIn(a) === "admin" || state.me.super_admin;
  if (needsProof && !state.me.stepped_up) return refuse(403, "forbidden", "step-up required", { step_up: true }), true;
  if (needsProof && state.me.super_admin && roleIn(a) !== "admin" && !body?.reason) return invalid("invalid reason");
  return organization();

  function organization(): boolean {
    if (b === "settings") return ok({ ...settings, role: roleIn(a), ...(admin ? { auto_join: { applies: it.domains.length > 0, domains: it.domains } } : null) });
    if (b === "sync") return ok({ now_ms: now, since_ms: now - DAY, repos: a === "acme" ? it.sync : [], refusals: a === "acme" ? it.refusals : [], next: null });
    if (b === "runner-mode") {
      if (!change) return ok(it.runner);
      if (!admin) return denied();
      if (body.enabled && it.runner.missing.length) return refuse(409, "conflict", "the GitHub App's installations do not grant what runner mode needs", { missing: it.runner.missing }), true;
      it.runner.enabled = body.enabled;
      return ok({ enabled: body.enabled, refused: body.enabled ? ["https://github.com/acme/handbook"] : [] });
    }
    if (b === "repos") return repository();
    if (b === "github" && c !== "installation-url") return !admin ? denied() : a !== "acme" ? ok({ installations: [], repositories: [], truncated: false }) : answer(installationRoute(it.sources, state.repositories[a]!, method, c, d, query, body));
    if (b === "secrets" || b === "secret-bindings") return secrets();
    if (!admin) return denied();
    if (b === "storage" && c === "cleanups") return cleanups(d, false);
    if (b === "storage") return ok(it.storage);
    if (b === "audit") return page(it.activity);
    if (b === "members" && d === "access") {
      const { user, role } = it.members[a]!.find(({ user }) => user === (c === "me" ? state.me.user : c)) ?? { user: c, role: "reader" as const };
      const given = (name: string) => it.given[name]?.find((each) => each.user === user)?.access ?? [];
      const repositories = state.repositories[a]!.map(({ name }) => name).sort().filter((name) => role === "admin" || given(name).length).map((name) => ({ name, ...comesTo(given(name), role) }));
      return ok({ user, role, repositories, next: null } satisfies MemberAccess);
    }
    if (b === "members") return members();
    if (b === "membership-source") {
      if (body.source === "github" && !settings!.github_installation) return refuse(409, "conflict", "bind an installation of a GitHub organization to the tenant first"), true;
      settings!.membership = body.source;
      return ok({ source: body.source });
    }
    if (b === "invitations") {
      if (method === "GET") return ok({ invitations: it.invitations });
      if (method === "DELETE") {
        const invitation = it.invitations.find((each) => each.id === c);
        if (!invitation) return missing();
        invitation.state = "revoked";
        return ok({ id: c, revoked: true });
      }
      it.invitations.unshift({ id: id("inv", 100 + it.invitations.length), email: body.email, github_account: null, role: body.role, expires_ms: now + body.expires_in_secs * 1000, state: "pending", repositories: !body.repositories ? null : body.repositories === "all" ? { all: true, count: 0, names: [], access: body.access } : { all: false, count: body.repositories.length, names: body.repositories.toSorted().slice(0, 5), access: body.access } });
      return ok({ id: it.invitations[0]!.id, role: body.role, expires_ms: it.invitations[0]!.expires_ms, delivery: it.mail ? "email" : "link", ...(it.mail ? null : { token: `sntl_${"5e".repeat(32)}` }) }, 201);
    }
    if (b === "service-accounts") {
      if (!c) {
        const user = id("usr", 70 + it.members[a]!.length);
        it.members[a]!.push({ user, display_name: body.name, username: null, kind: "service", role: body.role, active: true, source: "app", synced_ms: null, last_here: null, second_factor: null });
        return ok({ user, name: body.name, role: body.role }, 201);
      }
      if (!it.members[a]!.some(({ user, kind }) => user === c && kind === "service")) return missing();
      if (d === "repos") return give(e!, c);
      const grants = (it.grants[c] ??= []);
      if (method === "GET") return ok({ grants });
      const grant: Grant = { id: id("grt", 50 + grants.length), user: c, client_id: "service", kind: "service", scope: body.scope, tenant: "ten_1", repo: body.repo ? `repo_${body.repo}` : null, name: body.name, created_ms: now, expires_ms: now + body.expires_in_ms, last_used_ms: null, revoked: false };
      grants.unshift(grant);
      return ok({ grant: grant.id, refresh_token: `sntl_rt_${"7c".repeat(32)}`, expires_ms: grant.expires_ms, scope: body.scope }, 201);
    }
    return missing();
  }

  function give(repo: string, user: string): boolean {
    it.given[repo] = [...(it.given[repo] ?? []).filter((each) => each.user !== user), { user, access: body.access }];
    return ok({ user, repo, access: body.access });
  }

  function members(): boolean {
    const list = it.members[a]!;
    if (method === "GET") return ok({ members: list, next: null });
    const found = list.find(({ user }) => user === c);
    if (method === "DELETE") {
      if (!found) return missing();
      list.splice(list.indexOf(found), 1);
      return ok({ user: c, role: null });
    }
    const admins = list.filter(({ role }) => role === "admin");
    if (found && admins.length === 1 && admins[0] === found && body.role !== "admin") return refuse(409, "conflict", "the tenant's last administrator keeps the admin role"), true;
    if (c === state.me.user && !roleIn(a)) state.tenants.push({ ...state.tenants[0]!, slug: a, role: body.role });
    if (found) found.role = body.role;
    else if (c === state.me.user) list.push({ user: c, display_name: state.me.display_name, username: state.me.username, kind: "person", role: body.role, active: true, source: "app", synced_ms: null, last_here: null, second_factor: false });
    else if (c === NEWCOMER) list.push({ user: c, display_name: "New Person", username: null, kind: "person", role: body.role, active: true, source: "app", synced_ms: null, last_here: null, second_factor: false });
    else return missing();
    return ok({ user: c, role: body.role });
  }

  function repository(): boolean {
    const repos = state.repositories[a]!;
    if (!c) {
      if (!admin) return denied();
      if (repos.some(({ name }) => name === body.name)) return refuse(409, "conflict", "repository name already taken"), true;
      const refused = body.source ? createFrom(it.sources, body.name, body.source) : null;
      if (refused) return answer(refused);
      repos.push({ id: `repo_${body.name}`, name: body.name });
      return ok({ id: `repo_${body.name}`, name: body.name }, 201);
    }
    if (!repos.some(({ name }) => name === c)) return missing();
    if (d === "workflows") return admin ? answer(workflowRoute({ ...it.workflows, runner_mode: it.runner.enabled }, c, e, body)) : denied();
    if (d === "source" && !e && method === "DELETE" && admin) {
      const refused = wrong(c);
      if (refused) return refused;
    }
    if (d === "bound") {
      if (change && !admin) return denied();
      if (change) it.bounds[c] = body.percent;
      const pools = it.pools.filter((pool) => pool.owner === a || pool.grants.includes(a));
      return ok({ percent: it.bounds[c] ?? null, pools: pools.map(({ name, hold_percent }) => ({ name, percent: hold_percent })) } satisfies RepositoryBound);
    }
    const reply = sourceRoute(it.sources, c, method, d, e, body, admin);
    if (reply) return answer(reply);
    if (d === "grants" && method === "GET") return admin ? ok({ grants: grantsOf(it.members[a]!, it.given[c] ?? []), next: null } satisfies RepositoryGrants) : missing();
    if (d === "grants") return admin ? give(c, e!) : missing();
    if (d === "storage") {
      const repo = it.storage.repos.find(({ name }) => name === c)!;
      if (e === "shorter") return shorter(repo.waiting, c);
      if (body.quota_bytes === 0) return invalid("invalid quota");
      return limited(repo, it.storage.effective, c, { repo_quota_bytes: body.quota_bytes ?? 0 });
    }
    if (d === "durations") return ok(durationsOf(state, `${a}/${c}`, Number(query.get("runs") ?? 100), query.get("job")));
    if (d === "compare") {
      const compared = comparisonOf(state, query.get("base"), query.get("head"));
      return compared ? ok(compared) : missing();
    }
    if (d === "flakes") return ok(it.flaky);
    if (d === "logs") {
      const matches = it.matches.filter(({ text }) => text.includes(query.get("q")!));
      // The first answer stops halfway, as one that has read its share does.
      const more = !query.has("run") && matches.length > 3;
      return ok({
        matches: query.has("run") ? matches.slice(3) : matches.slice(0, 3),
        attempts_scanned: 14,
        scanned_bytes: 4 << 20,
        expired_attempts: query.has("run") ? 2 : 0,
        missing_logs: 0,
        runs_in_window: Number(query.get("runs")),
        next: more ? { run: runId(9), attempt: attemptId(91), after: 0, carry: null, runs: 9 } : null,
        complete: !more,
      });
    }
    return missing();
  }

  function secrets(): boolean {
    const repo = query.get("repo") ?? "";
    const writer = admin || roleIn(a) === "operator";
    if (!repo && !admin) return denied();
    const list = (it.secrets[repo] ??= []);
    if (b === "secret-bindings") {
      const [job, step] = [query.get("job") ?? "", query.get("step") ?? ""];
      const own = new Set(list.filter(({ active }) => active).map(({ name }) => name));
      const forAll = (it.secrets[""] ?? []).filter(({ active, repositories, name }) => active && repositories === "all" && !own.has(name)).map(({ name }) => name);
      if (method === "GET") return ok({ tenant: "ten_1", repo, bindings: it.bindings.filter((each) => each.repo === `repo_${repo}`), from_organization: forAll, next: null });
      it.bindings = it.bindings.filter((each) => !(each.repo === `repo_${repo}` && each.name === c && each.job === job && each.step === step));
      if (method === "DELETE") return ok({ bound: false });
      const source = (body?.from_tenant ? it.secrets[""]! : list).find((each) => each.name === c && each.active);
      if (!source || (body?.from_tenant && !it.allowed[c]?.includes(repo))) return missing();
      it.bindings.push({ repo: `repo_${repo}`, job, step, name: c, secret: source.id, override_tenant: Boolean(body?.override_tenant) });
      return ok({ tenant: "ten_1", binding: it.bindings.at(-1) });
    }
    if (c === "actions-imports") {
      const imports = (it.imports[repo] ??= []);
      if (!repo) return missing();
      if (method === "GET") {
        // Of the repositories here, all but one are on GitHub.
        const refused = repo === "infrastructure" ? { reason: "not_connected", message: "this repository is not connected through a GitHub App, so nothing proves that a workflow run is its own" } : null;
        return ok({ github_id: refused ? null : 74, refused, imports } satisfies ActionsImports);
      }
      if (method === "DELETE") {
        Object.assign(imports.find(({ id }) => id === d)!, { state: "ended", workflow: undefined });
        return ok(imports.find(({ id }) => id === d));
      }
      if (method === "PUT") {
        const pinned = imports.find(({ id }) => id === d)!;
        pinned.commit = body.sha;
        return ok(pinned);
      }
      const made = importOf(now, body);
      it.imports[repo] = [made, ...imports.filter(({ state }) => state === "delivered")];
      return ok(made);
    }
    if (d === "approval") {
      const secret = list.find(({ name, active }) => name === c && active);
      if (!secret) return missing();
      const strict = ["none", "admins", "not_author"];
      const less = strict.indexOf(body.approval) < strict.indexOf(secret.approval);
      if (less && !admin) return denied();
      if (less && !state.me.stepped_up) return refuse(403, "forbidden", "step-up required", { step_up: true }), true;
      secret.approval = body.approval;
      return ok({ tenant: "ten_1", secret });
    }
    if (d === "reach") {
      const secret = list.find(({ name, active }) => name === c && active);
      if (!secret) return missing();
      secret.repositories = body.repositories;
      it.bindings = it.bindings.filter(({ secret: id }) => id !== secret.id);
      it.allowed[c!] = body.keep ? state.repositories[a]!.map(({ name }) => name) : [];
      return ok({ tenant: "ten_1", secret });
    }
    if (d === "allow") {
      const allowed = (it.allowed[c] ??= []);
      if (method === "GET") {
        const from = allowed.findIndex((name) => `repo_${name}` === query.get("after")) + 1;
        const repos = allowed.slice(from, from + 100).map((name) => ({ id: `repo_${name}`, name }));
        return ok({ tenant: "ten_1", secret: c, repos, next: repos.length === 100 ? repos.at(-1)!.id : null });
      }
      it.allowed[c] = method === "PUT" ? [...allowed, repo] : allowed.filter((name) => name !== repo);
      return ok({ allowed: method === "PUT" });
    }
    if (method === "GET") return ok({ tenant: "ten_1", repo: repo || null, secrets: list, next: null });
    if (!writer) return denied();
    const known = list.find(({ name }) => name === c);
    const expected = Number(headers["if-match"]);
    if (!headers["idempotency-key"]) return invalid("Idempotency-Key is required");
    if (expected !== (known?.active ? known.version : 0)) return refuse(409, "conflict", "not allowed from the current state"), true;
    if (method === "DELETE") {
      const refused = wrong(c);
      if (refused) return refused;
      known!.active = false;
    } else if (known) Object.assign(known, { repositories: repo ? null : known.active ? known.repositories : "chosen", approval: known.active ? known.approval : "none", active: true, version: known.version + 1, updated_ms: now, updated_by: "Dana Okafor", actions_run: null });
    else list.push({ id: id("sec", 20 + list.length), tenant: "ten_1", repo: repo || null, name: c, version: 1, active: true, repositories: repo ? null : "chosen", approval: "none", created_ms: now, updated_ms: now, updated_by: "Dana Okafor", last_used_ms: null, actions_run: null });
    return ok({ tenant: "ten_1", secret: list.find(({ name }) => name === c) });
  }

  /** What is older than so many days, of one repository or of all. */
  function goes(days: number, repo: string | null): CleanupPreview {
    const kind = query.get("kind") as "logs" | "artifacts";
    const share = 20 / (days + 20);
    const repos = it.storage.repos
      .filter(({ name }) => !repo || name === repo)
      .map(({ name, usage }) => ({ name, items: Math.round(410 * share), bytes: Math.round((kind === "logs" ? usage.log_bytes : usage.artifact_bytes) * share) }))
      .filter((each) => each.bytes && days < 1000);
    const items = repos.reduce((sum, each) => sum + each.items, 0);
    return { kind, before_ms: now - days * DAY, items, bytes: repos.reduce((sum, each) => sum + each.bytes, 0), runs: Math.ceil(items / 3), pinned: kind === "artifacts" ? 1 : 0, oldest_ms: items ? now - 90 * DAY : null, newest_ms: items ? now - days * DAY : null, repos, more_repos: 0 };
  }

  /** `…/storage/shorter`: what a shorter time deletes, and calling one off. */
  function shorter(waiting: WaitingRetention[], repo: string | null = null): boolean {
    if (method === "GET") return ok(goes(Number(query.get("retention_secs") ?? 90 * 86_400) / 86_400, repo));
    const at = waiting.findIndex(({ kind }) => kind === query.get("kind"));
    if (at < 0) return missing();
    waiting.splice(at, 1);
    return ok({ called_off: true });
  }

  /** New limits: a shorter time wants the proof, and waits. */
  function limited(of: { policy: StoragePolicy; effective: StorageLimits; waiting: WaitingRetention[] }, above: StorageLimits, name: string, quota: Partial<StorageLimits>): boolean {
    const policy = policyOf(body);
    const waits: WaitingRetention[] = [];
    for (const [key, kind] of [["log_retention_ms", "logs"], ["artifact_retention_ms", "artifacts"]] as const) {
      if ((policy[key] ?? above[key]) >= of.effective[key]) continue;
      waits.push({ kind, retention_ms: policy[key], starts_ms: now + 600_000 });
      policy[key] = of.policy[key];
    }
    if (waits.length && !body.proof) return invalid("a shorter time deletes what is older, so it needs the proof");
    const refused = body.proof && wrong(name);
    if (refused) return refused;
    of.policy = policy;
    of.waiting = [...of.waiting.filter(({ kind }) => !waits.some((each) => each.kind === kind)), ...waits];
    of.effective = { ...of.effective, ...quota, log_retention_ms: policy.log_retention_ms ?? above.log_retention_ms, artifact_retention_ms: policy.artifact_retention_ms ?? above.artifact_retention_ms };
    return ok({ policy: of.policy, effective: of.effective, waiting: of.waiting });
  }

  function cleanups(which: string, forPlatform: boolean): boolean {
    const { storage } = it;
    if (method === "DELETE") {
      const open = storage.cleanups.find((each) => each.id === which);
      if (!open) return missing();
      Object.assign(open, { state: "called_off", ended_ms: now });
      return ok({ called_off: true });
    }
    if (method === "GET") {
      const days = Number(query.get("older_than_days"));
      return ok(goes(days, query.get("repo")));
    }
    const refused = wrong(body.repo ?? (forPlatform ? b : a));
    if (refused) return refused;
    const made = { id: id("cln", 10 + storage.cleanups.length), kind: body.kind, repo: body.repo ?? null, before_ms: body.before_ms, by: { name: state.me.display_name, platform: forPlatform }, created_ms: now, starts_ms: now + 600_000, state: "open" as const, items: 0, bytes: 0, ended_ms: null };
    storage.cleanups.unshift(made);
    return ok({ id: made.id, starts_ms: made.starts_ms });
  }

  function platform(): boolean {
    if (a === "tenants") {
      if (!b && method === "GET") return ok({ tenants: it.tenants, next: null });
      if (!b) {
        if (it.tenants.some(({ slug }) => slug === body.slug)) return refuse(409, "conflict", "slug already taken"), true;
        it.tenants.push({ ...it.tenants[0]!, id: `ten_${body.slug}`, slug: body.slug, members: 0, usage_bytes: 0, used_percent: 0 });
        it.settings[body.slug] = { ...it.settings.acme!, slug: body.slug, created_ms: now };
        it.members[body.slug] = [];
        state.repositories[body.slug] = [];
        return ok({ id: `ten_${body.slug}`, slug: body.slug }, 201);
      }
      const tenant = it.tenants.find(({ slug }) => slug === b);
      if (!tenant) return missing();
      if (c === "storage" && d === "cleanups") return cleanups(e, true);
      if (c === "storage" && d === "shorter") return shorter(it.storage.waiting);
      if (c === "storage") return limited(it.storage, limits(), b, { tenant_quota_bytes: body.quota_bytes ?? 100 * GIB });
      if (c === "suspend") {
        const refused = wrong(b);
        if (refused) return refused;
      }
      tenant.active = c === "reactivate";
      return ok(c === "suspend" ? { active: false, tokens_revoked: 3, invitations_revoked: 1, jobs_canceled: 1, jobs_cancel_requested: 1 } : { active: true });
    }
    if (a === "registrations") {
      if (!b) return ok({ pending: it.applications });
      it.applications = it.applications.filter(({ user }) => user !== b);
      return ok({ user: b, approved: c === "approve" });
    }
    if (a === "settings") {
      const shown = (): Settings => ({ waiting: it.waiting, settings: { ...it.deployment, source_destinations: it.sources.destinations }, defaults: DEFAULTS, sized: { tenant_quota_bytes: 50 * GIB, personal_quota_bytes: 10 * GIB } });
      if (!change) return ok(shown());
      const { proof, ...patch } = body;
      const next = merged(shown().settings, patch, DEFAULTS) as PlatformSettings;
      const waits = (["log_retention_secs", "artifact_retention_secs"] as const).filter((key) => next.storage[key] < it.deployment.storage[key]);
      if ((waits.length || next.backup.keep < it.deployment.backup.keep || next.backup.keep * next.backup.interval_secs < it.deployment.backup.keep * it.deployment.backup.interval_secs) && !proof) return invalid("proof: this deletes what is stored, so it has to be confirmed");
      const refused = proof && wrong("platform");
      if (refused) return refused;
      for (const key of waits) {
        const kind = key === "log_retention_secs" ? "logs" : "artifacts";
        it.waiting = [...it.waiting.filter((one) => one.kind !== kind), { kind, retention_ms: patch.storage[key] === null ? null : next.storage[key] * 1000, starts_ms: now + 600_000 }];
        next.storage[key] = it.deployment.storage[key];
      }
      const { storage } = next;
      if (storage.soft_percent > storage.hard_percent) return invalid("invalid storage.soft_percent: it must not be above hard_percent");
      if (next.auto_join.some((entry) => entry.endsWith("=dana"))) return invalid("a personal space takes no members");
      if (new Set(next.auto_join.map((entry) => entry.split("=")[0])).size < next.auto_join.length) return invalid("domain listed earlier");
      it.deployment = next;
      Object.assign(it.updates, next.updates);
      it.sources.destinations = next.source_destinations;
      return ok(shown());
    }
    if (a === "policy") return change ? ok((it.policy = body)) : ok(it.policy);
    if (a === "storage" && b === "shorter") return shorter(it.waiting);
    if (a === "storage" && b === "usage") {
      const of = query.get("tenant");
      if (of) return ok({ repos: it.storage.repos.map(({ id, name, usage }) => ({ id, name, logs: usage.log_bytes, artifacts: usage.artifact_bytes, shared_cache: usage.shared_cache_bytes })), cleanups: it.storage.cleanups } satisfies StorageOfRepositories);
      const users = it.tenants
        .filter(({ usage_bytes }) => usage_bytes)
        .map(({ id, slug, kind, active, usage_bytes }) => ({ id, slug, kind, active, logs: usage_bytes * 0.13, artifacts: usage_bytes * 0.87, uploads: 0, shared_cache: usage_bytes * 0.09 }));
      return ok({ more: 0, tenants: users.sort((x, y) => y.artifacts - x.artifacts) } satisfies StorageUsers);
    }
    if (a === "storage") return ok(it.platformStorage);
    if (a === "backups") {
      if (change) it.backups.scheduler!.running = true;
      return change ? ok({ started: true }, 202) : ok(it.backups);
    }
    if (a === "windows" && b === "images") {
      if (wrong("windows")) return true;
      const image = it.windows.images.find(({ worker }) => worker === path.split("/").at(-2))!;
      if (image.licence.state === "refused" && !image.licence.kept && !body.another_activation) return invalid("invalid another_activation: this may use another activation of your key");
      image.activation = { by: state.me.display_name, asked_ms: now, given: false };
      return ok(it.windows);
    }
    if (a === "windows") {
      if (method === "DELETE") return wrong("windows") || ((it.windows.key = null), ok({ removed: true }));
      if (change) {
        if (!/^([A-Z0-9]{5}-){4}[A-Z0-9]{5}$/i.test(body.key)) return invalid("key: it has five groups of five letters and digits");
        if (wrong("windows")) return true;
        it.windows.key = { edition: body.edition, ends_in: body.key.slice(-5).toUpperCase(), by: state.me.display_name, set_ms: now };
      }
      return ok(it.windows);
    }
    if (a === "updates") {
      if (b === "now") {
        if (wrong(it.updates.newest!.version)) return true;
        it.updates.running = { version: it.updates.newest!.version, by: state.me.display_name, since_ms: now, phase: "waiting" };
      }
      if (b === "check") it.updates.checking = true;
      if (b === "workers") for (const worker of it.updates.workers) if (worker.state === "failed" || worker.state === "later") Object.assign(worker, { state: "waits", detail: null });
      return ok(it.updates);
    }
    if (a === "audit") return page(it.audit);
    if (a === "service-log") return ok(it.serviceLog);
    if (a === "pools") {
      if (!b && !change) return ok({ pools: it.pools });
      if (!b) {
        if (it.pools.some(({ name }) => name === body.name)) return refuse(409, "conflict", "pool name already taken"), true;
        it.pools.push({ id: `pool_${body.name}`, name: body.name, kind: body.kind, owner: body.tenant ?? null, grants: [], shares: {}, hold_percent: 67, workers: 0 });
        return ok({ id: `pool_${body.name}`, name: body.name }, 201);
      }
      const pool = it.pools.find((each) => each.id === b)!;
      if (c === "bound") {
        pool.hold_percent = body.percent;
        return ok({ pool: b, hold_percent: body.percent });
      }
      if (c === "shares") {
        const shares = body.shares as Record<string, Share>;
        // The refusals of `share_pool_out`.
        if (Object.keys(shares).length && Object.keys(shares).sort().join() !== [...pool.grants].sort().join()) return invalid("share: every organization of a pool has one, or none has");
        const sizes = it.hosts.filter((host) => host.pool === b).map(({ host }) => host.effective);
        if (sizes.some((size) => size.cpu_millis < Object.values(shares).reduce((sum, share) => sum + share.cpu_millis, 0))) return invalid("share: together they are larger than the smallest worker");
        pool.shares = shares;
        return ok({ pool: b, shares: Object.keys(shares).length });
      }
      if (!it.tenants.some(({ slug, active }) => slug === d && active)) return missing();
      const others = pool.grants.filter((slug) => slug !== d);
      const share: Share | null = method === "PUT" && body?.cpu_millis ? body : null;
      const held = others.flatMap((slug) => pool.shares[slug] ?? []);
      // The three refusals of `grant_pool_share`.
      if (method === "PUT") {
        if (others.length && held.length > 0 !== (share !== null)) return invalid("share: every organization of a pool has one, or none has");
        if (share && !(share.memory_bytes > 0 && share.disk_bytes > 0)) return invalid("share");
        const sizes = it.hosts.filter((host) => host.pool === b).map(({ host }) => host.effective);
        const wanted = (key: keyof Share) => [...held, share!].reduce((sum, each) => sum + each[key], 0);
        if (share && sizes.some((size) => size.cpu_millis < wanted("cpu_millis") || size.memory_bytes < wanted("memory_bytes") || (size.disk_bytes > 0 && size.disk_bytes < wanted("disk_bytes")))) return invalid("share: together they are larger than the smallest worker");
      }
      pool.grants = method === "PUT" ? [...others, d].sort() : others;
      delete pool.shares[d];
      if (share) pool.shares[d] = share;
      return ok({ pool: b, granted: method === "PUT" });
    }
    if (a === "workers") {
      if (!b) return ok({ workers: it.hosts.map((host) => hostOf(state, it, host)), upgrade_command: "sudo sentinel-worker upgrade" });
      const host = it.hosts.find((each) => each.id === b);
      if (!host) return missing();
      if (c === "uninstall") {
        const refused = wrong(host.name);
        if (refused) return refused;
        host.uninstall_requested_ms = now;
        return ok({ worker: b, uninstall: "requested" }, 202);
      }
      if (c === "exposed") host.host.exposed = body.exposed;
      else host.host.approved = body;
      return ok(host.host);
    }
    if (a === "worker-setup") return ok(it.setup);
    if (a === "worker-enrollments") {
      if (!b && !change) return ok({ enrollments: it.enrollments, next_before: null });
      if (!b) {
        if (!["none", "egress"].includes(body.job_network)) return invalid("job_network must be none or egress");
        it.network = body.job_network;
        const issued: Enrollment = { id: id("tok", 1 + it.enrollments.length), pool: body.pool, state: "waiting", created_ms: now, expires_ms: now + body.lifetime_ms, host: { cpu_millis: body.cpu_millis, memory_bytes: body.memory_bytes, disk_bytes: body.disk_bytes, priority: body.priority }, worker: null };
        it.enrollments.unshift(issued);
        const secret = `sntl_${"9d".repeat(32)}`;
        const script = { url: "https://ci.example.test/api/v1/worker/install.sh", sha256: "4f".repeat(32) };
        const command = `f=$(mktemp) && curl -fsSL ${script.url} -o "$f" \\\n  && echo "${script.sha256}  $f" | sha256sum -c --quiet - \\\n  && $(command -v sudo) sh "$f" install${body.name ? ` --name ${body.name}` : ""} --job-network ${body.job_network} --with-packages <<'EOF'\n${secret}\nEOF\n`;
        return ok({ id: issued.id, pool: issued.pool, expires_ms: issued.expires_ms, host: issued.host, command, secret, script }, 201);
      }
      const enrollment = it.enrollments.find((each) => each.id === b);
      if (!enrollment) return missing();
      if (method === "DELETE") {
        enrollment.state = "withdrawn";
        return ok(null, 204);
      }
      return ok({ ...enrollment, machine: enrollment.worker ? it.hosts.find((each) => each.id === enrollment.worker) : null });
    }
    return missing();
  }

  /** A list of events, newest first, a page at a time. */
  function page(events: { seq: number }[]): boolean {
    const [before, limit] = [Number(query.get("before") ?? Infinity), Number(query.get("limit") ?? 100)];
    const shown = events.filter(({ seq }) => seq < before).slice(0, limit);
    return ok({ events: shown, next: shown.length === limit ? shown.at(-1)!.seq : null });
  }
}

const DEFAULTS: PlatformSettings = {
  placement_order: "fastest",
  source_destinations: [],
  auto_join: [],
  runners: { classes: [], group_id: 1 },
  backup: { interval_secs: 3000, keep: 24 },
  updates: { mode: "tell", from_hour: 0, to_hour: 0 },
  storage: { quota_bytes: 0, tenant_quota_bytes: null, personal_quota_bytes: null, soft_percent: 80, hard_percent: 100, log_retention_secs: 14 * 86_400, artifact_retention_secs: 90 * 86_400, run_artifact_bytes: 16 * GIB, source_fetch_bytes: 2 ** 29 },
};

/** RFC 7396, where null takes a member back to its default. */
function merged(into: any, patch: any, defaults: any): any {
  const out = { ...into };
  for (const [name, value] of Object.entries(patch)) out[name] = value === null ? defaults[name] : typeof value === "object" && !Array.isArray(value) ? merged(into[name], value, defaults[name]) : value;
  return out;
}

const ms = (secs: number | null | undefined) => (secs === null || secs === undefined ? null : secs * 1000);
const policyOf = (body: any): StoragePolicy => ({
  quota_bytes: body.quota_bytes ?? null,
  log_retention_ms: ms(body.log_retention_secs),
  artifact_retention_ms: ms(body.artifact_retention_secs),
  soft_percent: body.soft_percent ?? null,
  hard_percent: body.hard_percent ?? null,
});

interface Arrangement {
  /** The reader administers the platform, or acme. Both have proved that it is them, unless `proven` says otherwise. */
  platform?: boolean;
  admin?: boolean;
  proven?: boolean;
  mfa?: boolean;
  /** The reader is no member of acme. */
  outside?: boolean;
  /** Every reason a job can wait for and every state a worker can be in. */
  everything?: boolean;
  /** Moves the newest enrollment on. `unfit`: it is connected, but its sandbox does not work. */
  enroll?: Enrollment["state"] | "unfit";
  /** With one processor and 2 GiB of memory. */
  tiny?: boolean;
  /** Whole days until the controller's disk is full. */
  full?: number;
  /** The machine of the newest enrollment got its first job, which runs or has passed. */
  first?: "running" | "passed";
  set?: Partial<Office>;
}

/** `POST /__fake/office`: changes what the office holds. */
/** An import as it is opened. */
export const importOf = (now: number, asked: Partial<ActionsImport> = {}): ActionsImport => ({
  id: id("imp", 1),
  state: "open",
  branch: "sentinel-import-0123456789abcdef",
  commit: null,
  names: ["API_TOKEN"],
  environment: null,
  runner: null,
  replace: false,
  bind: true,
  opened_by: "Dana Okafor",
  opened_ms: now,
  expires_ms: now + 3_600_000,
  delivered: null,
  workflow: { path: ".github/workflows/sentinel-import.yml", text: 'name: "Sentinel import 89abcdef"\non:\n  push:\n    branches: [sentinel-import-0123456789abcdef]\npermissions:\n  id-token: write\n' },
  ...asked,
});

export function arrange(state: World, it: Office, input: Arrangement) {
  if (input.platform !== undefined) state.me.super_admin = input.platform;
  if (input.admin) state.tenants.find(({ slug }) => slug === "acme")!.role = "admin";
  if (input.platform || input.admin) state.me.stepped_up = true;
  if (input.proven !== undefined) state.me.stepped_up = input.proven;
  if (input.mfa !== undefined) {
    state.me.mfa = input.mfa;
    state.account.security.mfa = { enrolled: input.mfa, pending: false, recovery_codes_remaining: input.mfa ? 10 : 0 };
  }
  if (input.outside) state.tenants = state.tenants.filter(({ slug }) => slug !== "acme");
  if (input.everything) everything(it);
  if (input.set) Object.assign(it, input.set);
  if (input.full) it.platformStorage.forecast!.full_ms = Date.now() + (input.full + 0.5) * DAY;
  if (input.first) {
    const from_ms = Date.now() - 41_000;
    it.ran[id("wrk", 9)] = [{ attempt: attemptId(1), job: id("job", 1), name: "build", run: LIVE, repository: { tenant: "acme", name: "app" }, state: input.first, cpu_millis: 4000, memory_bytes: 8 * GIB, from_ms, to_ms: input.first === "passed" ? from_ms + 38_000 : null }];
  }
  if (input.enroll) {
    const enrollment = it.enrollments[0]!;
    enrollment.state = input.enroll === "unfit" ? "connected" : input.enroll;
    if (["enrolled", "connected", "unfit"].includes(input.enroll)) {
      if (!enrollment.worker) {
        enrollment.worker = id("wrk", 9);
        it.hosts.push({ ...structuredClone(it.hosts[0]!), id: enrollment.worker, name: "build-9", pool: enrollment.pool });
      }
      const host = it.hosts.at(-1)!;
      host.connected = input.enroll !== "enrolled";
      host.ready = input.enroll === "connected";
      if (input.tiny) host.host.reported = host.host.effective = { ...host.host.effective, cpu_millis: 1000, memory_bytes: 2 * GIB };
      it.ran[host.id] ??= [];
      if (host.connected && !it.workers.some((worker) => worker.id === host.id)) it.workers.push({ ...structuredClone(it.workers[0]!), id: host.id, name: host.name, pool: host.pool, labels: it.network === "egress" ? ["egress"] : [] });
    }
  }
}

function everything(it: Office, now = Date.now()) {
  const reasons: QueuedJob["reason"][] = [
    { code: "no_matching_worker", cpu_millis: 32_000, memory_bytes: 96 * GIB, cpu_short: 16_000, memory_short: 32 * GIB, closest: { id: id("wrk", 1), name: "build-1", cpu_millis: 16_000, memory_bytes: 64 * GIB }, text: "no worker is large enough for 32 cores and 96 GiB of memory; the closest, build-1, has 16 cores and 64 GiB" },
    { code: "disk_short", disk_bytes: 200 * GIB, disk_short: 80 * GIB, closest: { id: id("wrk", 1), name: "build-1", disk_bytes: 120 * GIB }, text: "no worker has 200 GiB of scratch disk; the closest, build-1, has 120 GiB" },
    { code: "worker_offline", workers: [{ id: id("wrk", 3), name: "arm-1" }], more: 0, text: "the workers that could run it are offline: arm-1" },
    { code: "arch_mismatch", arch: "riscv64", have: ["aarch64", "x86_64"], text: "no worker is riscv64; the workers are amd64 and arm64" },
    { code: "label_missing", arch: null, labels: ["egress", "gpu"], nowhere: ["gpu"], closest: { id: id("wrk", 1), name: "build-1", lacks: ["egress", "gpu"] }, text: "no worker has the label gpu" },
    { code: "runtime_missing", os: "linux", isolation: "microvm", docker: false, have: [{ os: "linux", isolation: ["container"] }], text: "no worker runs Linux in a microVM; there is Linux in a container" },
    { code: "no_worker", pools: 1, text: "its organization has no worker" },
    { code: "policy", detail: "image unresolved", text: "its image is being looked up" },
    { code: "resource_lock", resource: "staging-database", text: "another job is using staging-database" },
    { code: "storage", detail: "disk_below_watermark", text: "the controller is short of disk space" },
    { code: "dependency", text: "other jobs of the run have to end first" },
    { code: "capacity", text: "the workers that could run it are busy" },
    { code: "repository_bound", text: "this repository already uses 8 of its 8 cores on a worker" },
    { code: "organization_bound", text: "this organization already uses 24 GiB of its 26.8 GiB of memory on a worker" },
    { code: "drain", workers: [{ id: id("wrk", 1), name: "build-1" }], more: 0, text: "the workers that could run it are draining: build-1" },
    { code: "runs_again", text: "a fault ended its last attempt, and it runs again in a moment" },
    { code: "held_off", workers: [{ id: id("wrk", 25), name: "flaky-machine-1" }], more: 0, text: "the workers that could run it have lost several jobs in a row and are held off: flaky-machine-1" },
    { code: "concurrency_limit", text: "its concurrency group is full" },
    { code: "fairness_hold", text: "pull requests go first, until this job has waited for 3 minutes" },
    { code: "own_first", text: "room is kept for a job that has waited longer" },
    { code: "locality_wait", text: "a worker that holds its caches is about to be free" },
    { code: "ready", text: "it starts next" },
    { code: "runtime_missing", os: "linux", isolation: "microvm", docker: true, have: [{ os: "linux", isolation: ["container", "microvm"] }], text: "no worker can give a job a Docker engine, which takes KVM on an amd64 machine" },
  ];
  const jobs = reasons.map((reason, i): QueuedJob => ({ job: id("job", 100 + i), name: `job-${i + 1}`, run: runId(i < 10 ? 4 : 1), repo: i < 10 ? "repo_web" : "repo_app", age_ms: (reasons.length - i) * 61_000, reason, ...(reason.code === "runs_again" ? { fault: { failure_class: "worker_lost", failure: null } } : null) }));
  it.queue.acme = { jobs, total: 340, paused: "disk_below_watermark" };

  const [worker, host] = [it.workers[0]!, it.hosts[0]!];
  const add = (n: number, name: string, seen: Partial<Worker>, record: Partial<Host> = {}) => {
    const machine = { ...structuredClone(worker), ...seen, id: id("wrk", n), name };
    const { arch, connected, last_seen_ms, software } = machine;
    it.workers.push(machine);
    it.hosts.push({ ...structuredClone(host), id: machine.id, name, arch, connected, last_seen_ms, software, ...record });
  };
  const capped = structuredClone(host.host);
  capped.approved = { cpu_millis: 8000, memory_bytes: 32 * GIB, disk_bytes: 100 * GIB, priority: 10 };
  capped.effective = { cpu_millis: 8000, memory_bytes: 32 * GIB, disk_bytes: 100 * GIB };
  const small = (n: number) => Array.from({ length: n }, () => ({ cpu_millis: 4000, memory_bytes: 8 * GIB }));
  add(20, "unfit-1", {}, { ready: false, isolation: [] });
  add(21, "leaving-1", { draining: true, draining_since_ms: now - HOUR }, { uninstall_requested_ms: now - 5 * 60_000 });
  it.elsewhere[id("wrk", 21)] = small(2);
  add(22, "capped-1", {}, { host: capped });
  it.elsewhere[id("wrk", 22)] = small(3);
  add(25, "flaky-machine-1", { held_off_until_ms: Date.now() + 47_000 }, { missing_images: [`registry.example.com/library/docker@sha256:${"2e5afaf0".repeat(8)}`] });
  add(23, "older-1", { software: "sentinel 0.1.7" }, { outdated: true });
  add(24, "silent-1", { connected: false, last_seen_ms: null, transport: null, capacity: undefined, cache_bytes: undefined }, { ready: false, source: null });
}
