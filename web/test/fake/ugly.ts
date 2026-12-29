/**
 * What a page must hold with: `POST /__fake/ugly`, or `UGLY=1` for `test/serve.ts` and `test/dev.ts`. Adds to the world
 * runs with 64 jobs, a matrix with equal failures, lengths from 0.3 s to 40 min, long and missing names, and every
 * state; forty machines or one; a hundred repositories; a day of 5,000 runs.
 */
import type { FailureReason, Failure, JobState, Outcome, Pipeline, RepositorySummary, RunState } from "../../src/api/types.ts";
import type { Host } from "../../src/api/administration.ts";
import { attemptId, FAILED_ATTEMPT, type HeldJob, type HeldRun, IMAGE, LIVE, job, onGithub, type Origin, pull, push, run, runId, schedule, type World } from "./data.ts";
import { GrowingLog } from "./log.ts";
import { type Office, REMOTE_WORKER } from "./office.ts";

export interface Ugly {
  /** Machines, 40 by default. */
  workers?: number;
  /** Repositories in all, 100 by default. */
  repositories?: number;
}

/** From the environment: `1`, or the options as JSON. */
export const uglyFrom = (value: string | undefined): Ugly | undefined => (value ? (value === "1" ? {} : (JSON.parse(value) as Ugly)) : undefined);

const MINUTE = 60_000;
const DAY = 86_400_000;
const GIB = 2 ** 30;

/** The runs by what is wrong with them, for tests and pictures. */
export const UGLY = {
  matrix: runId(201),
  wide: runId(202),
  uneven: runId(203),
  typeError: runId(204),
  exitCode: runId(205),
  nameless: runId(206),
  waiting: runId(207),
  canceled: runId(208),
  overdue: runId(209),
  unknownLength: runId(210),
  timedOut: runId(211),
  workerLost: runId(212),
  unread: runId(213),
  manyFailures: runId(214),
  noArtifact: runId(215),
};
export const LONG_TITLE =
  "Vollständige Wiederherstellungsübung für die Auftragsdatenbank mit Prüfsummenvergleich, Schlüsselwechsel und folgender Benachrichtigung aller Bereitschaftsgruppen, damit niemand im Januar noch einmal von Hand abgleichen muss, was die Maschine besser kann!!";
export const LONG_BRANCH = "dependabot/npm_and_yarn/packages/checkout/opentelemetry-api-logs-0.21.4";
export const LONG_PATH = "packages/checkout/src/server/handlers/payment-provider/adyen/webhooks/__tests__/notification.handler.test.ts";
export const LONG_ERROR =
  "Type '{ id: string; amount: { currency: string; value: number; }; lines: OrderLines; }' is not assignable to type 'IntrinsicAttributes & CheckoutSummaryProps & { children?: ReactNode; }'. Property 'shippingAddress' is missing in type '{ id: string; amount; }' but required here.";

/** A `cargo test` run of 1,264 lines in frames of about twenty, with colours, a warning, the failure and a summary. */
export function longLog(): { log: GrowingLog; seq: number; line: number } {
  const lines = ["\u001b[1m\u001b[32m    Updating\u001b[0m crates.io index"];
  const crates = ["serde", "tokio", "hyper", "rustls", "sqlx-core", "tracing", "blake3", "zstd-sys", "regex-automata", "aws-lc-sys"];
  for (let i = 0; i < 380; i++) lines.push(`\u001b[1m\u001b[32m   Compiling\u001b[0m ${crates[i % crates.length]}-${i} v${i % 4}.${i % 17}.${i % 9}`);
  lines.push(
    "\u001b[1m\u001b[33mwarning\u001b[0m\u001b[1m: unused variable: `attempt`\u001b[0m",
    "  \u001b[1m\u001b[34m-->\u001b[0m crates/intake/src/queue.rs:88:9",
    "   \u001b[1m\u001b[34m|\u001b[0m",
    "\u001b[1m\u001b[34m88\u001b[0m \u001b[1m\u001b[34m|\u001b[0m     let attempt = queue.next().await?;",
    "   \u001b[1m\u001b[34m|\u001b[0m         \u001b[1m\u001b[33m^^^^^^^\u001b[0m \u001b[1m\u001b[33mhelp: if this is intentional, prefix it with an underscore: `_attempt`\u001b[0m",
    "",
    "\u001b[1m\u001b[32m    Finished\u001b[0m `test` profile [unoptimized + debuginfo] target(s) in 58.31s",
    "",
    "running 842 tests",
  );
  for (let i = 0; lines.length < 1226; i++) lines.push(`test ${crates[i % crates.length]!.replaceAll("-", "_")}::tests::case_${String(i).padStart(4, "0")} ... \u001b[32mok\u001b[0m`);
  lines.push(
    "test delivery::tests::a_retry_starts_one_run ... \u001b[31mFAILED\u001b[0m",
    "thread 'delivery::tests::a_retry_starts_one_run' panicked at crates/intake/src/delivery.rs:214:9:",
    "assertion `left == right` failed: a retried delivery must not start a second run",
    "  left: 2",
    " right: 1",
  );
  while (lines.length < 1261) lines.push(`   ${lines.length - 1231}: core::ops::function::FnOnce::call_once{{vtable.shim}} at /rustc/9fc6b431/library/core/src/ops/function.rs:${250 + (lines.length % 40)}`);
  lines.push("", "test result: \u001b[31mFAILED\u001b[0m. 841 passed; 1 failed; 0 ignored; 0 measured; finished in 41.07s", "error: test failed, to rerun pass `-p intake --lib`");
  const log = new GrowingLog().add(0, "Fetching the toolchain\nrustc 1.97.0\n");
  let seq = 0;
  for (let at = 0; at < lines.length; at += 20) {
    log.add(1, `${lines.slice(at, at + 20).join("\n")}\n`);
    if (at <= 1228 && at + 20 > 1228) seq = log.last();
  }
  return { log: log.finish(), seq, line: 2 + 1229 };
}

export function uglify(state: World, books: Office, { workers = 40, repositories = 100 }: Ugly = {}): void {
  const now = Date.now();
  const ago = (minutes: number) => now - minutes * MINUTE;
  const long = longLog();

  interface Planned {
    name: string;
    state: JobState;
    /** Seconds after the run began: could start, got a worker, first step, end. */
    marks: number[];
    reason?: Partial<FailureReason>;
    log?: GrowingLog;
    extra?: Partial<HeldJob>;
    needs?: string[];
    cores?: number;
  }
  const add = (n: number, repo: string, is: RunState, created: number, origin: Origin, usual: number | null, planned: Planned[], extra: Partial<HeldRun> = {}) => {
    const jobs = planned.map(({ name, state: outcome, marks: [ready, start, work, end], reason, log, extra: more }, i) => {
      const marks = [ready, start, work, end === undefined ? undefined : Math.max(work ?? 0, end - 0.05), end].filter((mark) => mark !== undefined);
      const made = job(n * 100 + i, name, outcome, created, marks, more);
      if (!made.attempt) return made;
      if (log) state.logs.set(made.attempt, log);
      // No step failed: something else ended the job.
      const after = reason?.step === null;
      const step = { index: 1, id: reason?.step?.id ?? "test", outcome: outcome === "timed_out" ? ("timed_out" as const) : ("failed" as const), exit_code: outcome === "timed_out" ? null : (reason?.step?.exit_code ?? 1), signal: null };
      if (reason) {
        const { step: _, ...rest } = reason;
        state.reasons.set(made.attempt, { attempt: made.attempt, kind: "message", step: after ? null : step, message: null, test: null, path: null, line: null, values: [], log_seq: log?.last() ?? null, log_line: log ? log.lineAt(log.last()) : null, end_line: log ? log.lineAt(log.last()) : null, hint: null, group: `${n}-${i}`, ...rest });
      }
      if (outcome === "failed" || outcome === "timed_out") {
        const known = state.failures.get(FAILED_ATTEMPT)!;
        state.failures.set(made.attempt, { ...known, attempt: made.attempt, run: runId(n), job: made.id, authoritative: { current_attempt: true, job_state: outcome, failure_class: more?.failure_class ?? outcome }, failed_step: after ? null : step, reports: [], tail: { frames: (log?.frames ?? []).slice(-3).map(({ seq, ...frame }) => ({ sequence: seq, ...frame })) } } satisfies Failure);
      }
      if (made.terminal && outcome !== "infra_failed" && work !== undefined && end !== undefined) {
        const bad = outcome !== "passed" && !after;
        state.steps.set(made.attempt, { attempt: made.attempt, present: true, timings_ns: { checkout: 2.1e9, image_pull: 0.4e9, steps: (end - work) * 1e9 }, image_present: true, guest_image: null, services_ended: runId(n) === UGLY.exitCode ? ["postgres"] : [], oom_kills: 0, reuse: null, detail: null, finalizer: runId(n) === UGLY.exitCode ? { outcome: "failed", duration_ns: 2e8, annotation: "finalizer exited with 3" } : null, steps: [
          { index: 0, id: "install", outcome: "passed", duration_ns: (end - work) * 0.1e9 },
          { index: 1, id: step.id, outcome: bad ? (outcome === "canceled" ? "signaled" : step.outcome) : "passed", ...(bad && step.exit_code !== null ? { exit_code: step.exit_code } : null), duration_ns: (end - work) * 0.9e9 },
          { index: 2, id: "report", outcome: bad ? "not_run" : "passed" },
        ] });
        state.caches.set(made.attempt, { attempt: made.attempt, present: true, image_present: true, caches: [{ name: "pnpm-store", outcome: i % 5 ? "hit" : "miss", bytes: i % 5 ? 734 * 2 ** 20 : 0 }] });
      }
      return made;
    });
    const made = run(n, repo, is, created, origin, jobs, { cancel_requested: is === "canceled", ...extra });
    state.runs.set(made.id, { run: made, version: 1 });
    state.usual.set(made.id, usual === null ? null : { run: usual * 1000, jobs: Object.fromEntries(planned.map(({ name, marks }) => [name, Math.max(1000, ((marks[3] ?? usual * 0.8) - (marks[1] ?? usual * 0.3)) * 950)])) });
    state.pipelines.set(made.id, { jobs: planned.map(({ name, needs = [], cores = 2 }) => ({ name, needs, image: IMAGE, cpu_millis: cores * 1000, memory_bytes: cores * GIB, steps: [{ id: "install", timeout_secs: 300 }, { id: "test", timeout_secs: 600 }, { id: "report", timeout_secs: 60 }] })) } satisfies Pipeline);
    state.artifacts.set(made.id, []);
  };

  const equal: Partial<FailureReason> = { kind: "values", step: { index: 1, id: "unit tests", outcome: "failed", exit_code: 101, signal: null }, message: "assertion `left == right` failed: a retried delivery must not start a second run", test: "delivery::tests::a_retry_starts_one_run", path: "crates/intake/src/delivery.rs", line: 214, values: [{ label: "left", value: "2" }, { label: "right", value: "1" }], log_seq: long.seq, log_line: long.line, end_line: long.line, hint: null, group: "matrix" };
  const cells = Array.from({ length: 32 }, (_, i): Planned => {
    const failed = [4, 11, 27].includes(i);
    const start = 41 + Math.floor(i / 6) * 22 + (i % 6);
    return { name: `test (${i % 2 ? "ubuntu-24.04" : "debian-13"}, node ${20 + (i % 3) * 2}, shard ${i + 1}/32)`, state: failed ? "failed" : "passed", marks: [40, start, start + 5, start + 60 + ((i * 7) % 31)], needs: ["build"], cores: 4, ...(failed ? { reason: equal, log: long.log } : null) };
  });
  add(201, "repo_app", "failed", ago(9), pull(12873, "queue/claim-by-lease", "Migrate the webhook delivery queue to claims by lease", "Priya Raman"), 215, [
    { name: "lint", state: "passed", marks: [0, 0.4, 4, 38] },
    { name: "typecheck", state: "passed", marks: [0, 0.5, 5, 31] },
    { name: "build", state: "passed", marks: [0, 0.4, 6, 40], cores: 8 },
    ...cells,
    { name: "integration", state: "skipped", marks: [], needs: cells.map(({ name }) => name) },
    { name: "e2e (chromium)", state: "skipped", marks: [], needs: cells.map(({ name }) => name) },
    { name: "e2e (firefox)", state: "skipped", marks: [], needs: cells.map(({ name }) => name) },
    { name: "package", state: "passed", marks: [40, 66, 70, 244], needs: ["build"] },
    { name: "deploy-preview", state: "skipped", marks: [], needs: ["package", "integration"] },
  ]);
  add(202, "repo_web", "active", ago(2.2), push("main", "Split the checkout into packages", "Tomás Rivera"), 240, Array.from({ length: 64 }, (_, i): Planned => {
    const name = `package-${String(i + 1).padStart(2, "0")}`;
    const start = Math.floor(i / 10) * 24 + (i % 10) * 0.6;
    if (start > 125) return { name, state: "queued", marks: [0] };
    return start + 48 < 132 ? { name, state: "passed", marks: [0, start, start + 3, start + 30 + ((i * 5) % 18)] } : { name, state: "running", marks: [0, start, start + 3] };
  }));
  add(203, "repo_infra", "passed", ago(140), push(LONG_BRANCH, LONG_TITLE, "Maximiliane Schulze-Wittenberg"), 2380, [
    { name: "check-the-format-of-every-terraform-module-in-this-repository", state: "passed", marks: [0, 0.1, 0.15, 0.4] },
    { name: "restore", state: "passed", marks: [0.4, 1.2, 9, 2412], needs: ["check-the-format-of-every-terraform-module-in-this-repository"], cores: 16 },
  ]);
  add(204, "repo_web", "failed", ago(23), pull(1204, LONG_BRANCH, "Bump @opentelemetry/api-logs from 0.21.3 to 0.21.4", "dependabot[bot]"), 118, [
    { name: "typecheck", state: "failed", marks: [0, 0.6, 7, 49], reason: { step: { index: 1, id: "tsc", outcome: "failed", exit_code: 2, signal: null }, message: LONG_ERROR, path: LONG_PATH, line: 1287, log_seq: 2, log_line: 14 }, log: new GrowingLog().add(0, "Lockfile is up to date\n").add(1, `${"src/index.ts: checked\n".repeat(12)}${LONG_PATH}(1287,14): error TS2322: ${LONG_ERROR}\n`).finish() },
    { name: "unit", state: "passed", marks: [0, 0.6, 7, 96] },
    { name: "deploy", state: "skipped", marks: [], needs: ["typecheck", "unit"] },
  ]);
  state.files.set(LONG_PATH, Array.from({ length: 1300 }, (_, i) => (i === 1286 ? "    render(<CheckoutSummary {...notification.order} lines={notification.order.lines.map(toOrderLine)} />);" : `    expect(notification.steps[${i}]).toBeDefined();`)));
  add(205, "repo_infra", "failed", ago(31), push("main", "Turn on versioning for the artifact bucket", "Mina Haddad"), 71, [
    { name: "apply", state: "failed", marks: [0, 1, 6, 44], log: new GrowingLog().add(0, "Initializing the backend...\n").add(1, "Acquiring state lock. This may take a few moments...\naws_s3_bucket.artifacts: Refreshing state... [id=acme-artifacts]\naws_iam_role.worker: Refreshing state... [id=worker]\nPlan: 1 to add, 2 to change, 0 to destroy.\naws_s3_bucket_versioning.artifacts: Creating...\nerror: operation error S3: PutBucketVersioning, https response error StatusCode: 403\n  with aws_s3_bucket_versioning.artifacts,\n  on storage.tf line 41\nReleasing state lock. This may take a few moments...\n").finish() },
  ]);
  add(206, "repo_dots", "passed", ago(4), { trigger: null, ref: null, pr: null, subject: null, author: null }, null, [{ name: "check", state: "passed", marks: [0, 0.1, 0.2, 0.34] }], { pipeline: null });
  add(207, "repo_infra", "pending", ago(6), pull(97, "arm/edge-images", "Build arm64 images for the edge nodes", "Sam Whitlock"), 300, [{ name: "image", state: "queued", marks: [0], cores: 16 }, { name: "publish", state: "blocked", marks: [], needs: ["image"] }]);
  add(208, "repo_app", "canceled", ago(14), pull(482, "priya/retry-jitter", "Retry webhook deliveries with jitter", "Priya Raman"), 170, [
    { name: "lint", state: "passed", marks: [0, 0.4, 4, 38] },
    { name: "test", state: "canceled", marks: [38, 38.6, 47, 62], needs: ["lint"] },
    { name: "build", state: "canceled", marks: [38, 61, 61.5, 62], needs: ["lint"] },
    { name: "deploy", state: "canceled", marks: [], needs: ["test", "build"] },
  ]);
  add(209, "repo_app", "active", ago(3.4), push("release/2.14", "Release 2.14", "Dana Okafor"), 170, [
    { name: "lint", state: "passed", marks: [0, 0.4, 4, 38] },
    { name: "test", state: "running", marks: [38, 38.6, 47], needs: ["lint"] },
    { name: "build", state: "finalizing", marks: [38, 39, 45], needs: ["lint"] },
  ]);
  add(210, "repo_dots", "active", ago(0.7), push("try/new-shell", "Try another shell", "Dana Okafor"), null, [{ name: "install", state: "running", marks: [0, 0.3, 1] }, { name: "check", state: "blocked", marks: [], needs: ["install"] }]);
  add(211, "repo_web", "timed_out", ago(52), schedule, 480, [
    { name: "build", state: "passed", marks: [0, 0.4, 5, 71] },
    { name: "nightly-browser-suite", state: "timed_out", marks: [71, 72, 75, 675], needs: ["build"], extra: { failure_class: "timed_out", fence: 2, attempt_number: 2 }, log: new GrowingLog().add(1, "Running 418 of 770 tests using 4 workers\n  ✓ checkout › pays with a saved card (4.1s)\n  - checkout › waits for the bank's page\n").finish() },
  ], { pipeline: "nightly" });
  add(212, "repo_infra", "infra_failed", ago(66), schedule, 70, [{ name: "drift", state: "infra_failed", marks: [0, 0.5, 4, 95], extra: { failure_class: "worker_lost", log_state: "incomplete" }, log: Object.assign(new GrowingLog().add(1, "Refreshing state...\n"), { overdue: true }) }]);
  add(213, "repo_web", "failed", now - 41_000, push("main", "Read prices from the new service", "Ines Carvalho"), 90, [{ name: "unit", state: "failed", marks: [0, 0.4, 4, 40], log: long.log }]);
  state.unread.add(attemptId(21300));
  add(214, "repo_web", "failed", ago(95), pull(1188, "server-actions", "Move checkout to server actions", "Ines Carvalho"), 150, Array.from({ length: 14 }, (_, i): Planned => ({
    name: `e2e-${["cart", "search", "login", "address", "payment", "voucher", "refund", "profile", "wishlist", "returns", "invoice", "newsletter", "stock", "consent"][i]}`,
    state: i < 11 ? "failed" : "passed",
    marks: [0, 1 + i, 6 + i, 80 + i * 6],
    ...(i < 11 ? { log: long.log, reason: { step: { index: 1, id: "playwright", outcome: "failed", exit_code: 1, signal: null }, message: `expect(locator).toHaveText(expected) failed\nLocator: getByRole('status')\nTimeout: 5000ms`, test: `checkout › step ${i + 1}`, hint: i === 4 ? "This job had no network. To give it one, let it run on a worker that allows it: runs_on: { labels: [egress] }" : null, path: `e2e/checkout-${i + 1}.spec.ts`, line: 88 + i, kind: "values" as const, values: [{ label: "Expected", value: "Paid" }, { label: "Received", value: i % 2 ? "Waiting for the bank" : "" }] } } : null),
  })));
  // As the worker words it in `artifacts::required_missing`.
  add(215, "repo_app", "failed", ago(75), push("main", "Build the installer in its own folder", "Mina Haddad"), 120, [
    { name: "test", state: "passed", marks: [0, 0.4, 4, 60] },
    { name: "package", state: "failed", marks: [0, 0.5, 5, 96], extra: { failure_class: "artifact_missing" }, reason: { step: null, message: "required artifact `installer` was not published: no file matches `dist/*.msi` or `dist/*.deb`", log_seq: null, log_line: null, end_line: null }, log: new GrowingLog().add(0, "Lockfile is up to date\n").add(1, "Built target/installer/sentinel.msi\n").add(2, "Done\n").finish() },
  ]);

  state.logs.set(FAILED_ATTEMPT, long.log);
  Object.assign(state.reasons.get(FAILED_ATTEMPT)!, { log_seq: long.seq, log_line: long.line });
  state.histogram = Array.from({ length: 96 }, (_, i) => {
    const passed = Math.round(46 + 30 * Math.sin(((i - 30) / 96) * 2 * Math.PI) + ((i * 37) % 13));
    return { passed, failed: Math.round((passed * ((i * 17) % 23)) / 140), ...(i % 9 === 2 ? { allowed_failure: 6 } : null), ...(i % 11 === 4 ? { canceled: 3 } : null), ...(i === 95 ? { active: 4, pending: 1 } : null) };
  });

  const acme = state.repositories.acme!;
  const kinds = ["payments-gateway", "customer-notification-service", "design-tokens", "terraform-provider-acme-internal", "edge"];
  while (Object.values(state.repositories).flat().length < repositories) {
    const n = acme.length;
    acme.push({ id: `repo_u${n}`, name: `${kinds[n % kinds.length]}-${n}` });
  }
  const today = Math.floor(now / DAY) * DAY;
  state.summaries = Object.entries(state.repositories)
    .flatMap(([tenant, repos]) => repos.map(({ id, name }) => ({ id, tenant, name })))
    .map(({ id, tenant, name }, n): RepositorySummary => {
      const usual = [158_000, 156_000, 219_000, 71_000, 43_000, 1_200, 2_412_000][n % 7]!;
      const quiet = n % 13 === 12;
      const unnamed = !quiet && n % 9 === 7;
      const state = (["failed", "passed", "passed", "passed", "timed_out", "passed", "infra_failed"] as Outcome[])[n % 7]!;
      const bad = (i: number) => (i * 31 + n * 7) % 19 === 0;
      const length = (i: number) => Math.round(usual * (0.85 + ((i * 13 + n * 5) % 30) / 100));
      return {
        ...{ id, repository: { tenant, name }, branch: quiet || unnamed ? null : n % 9 === 5 ? "trunk" : "main", pipeline: null },
        state: quiet || (unnamed && state === "passed") ? null : state,
        instead: unnamed ? { branch: "feature/a-branch-beside-the-others", state } : null,
        by: quiet ? null : { run: `run_u${n}`, trigger: n % 7 === 4 ? "schedule" : n % 7 === 3 ? "manual" : "push" },
        last_run_ms: quiet ? null : now - n * 11 * MINUTE,
        usual_ms: quiet ? null : usual,
        results: quiet ? [] : Array.from({ length: n % 6 === 5 ? 4 : 60 }, (_, i) => (i === 41 ? ["canceled", length(i) / 3] : i % 23 === 5 ? ["allowed_failure", length(i)] : [bad(i) ? "failed" : "passed", i % 37 === 9 ? null : length(i)])),
        days: quiet ? [] : Array.from({ length: 14 }, (_, i) => ({ day_ms: today - (14 - i) * DAY, median_ms: i === 6 ? null : Math.round(usual * (n % 5 === 1 && i > 9 ? 1.3 : 1.1 - i * 0.012)), passed: 20 + ((i * 7) % 11), failed: (i + n) % 5 })),
        change_ms: quiet || n % 6 === 5 ? null : n % 5 === 1 ? 38_000 : -Math.round(usual * 0.08),
        unstarted: null,
      };
    });

  const like = books.workers[0]!;
  const twin = books.hosts[0]!;
  const sizes = [24, 12, 4, 8, 64, 16, 128, 6];
  const id = (n: number) => `wrk_019b4c7e-${String(500 + n).padStart(4, "0")}-4000-8000-${String((500 + n) * 6151).padStart(12, "0")}`;
  books.workers = Array.from({ length: workers }, (_, n) => {
    const cores = sizes[n % sizes.length]!;
    const [offline, draining] = [n % 17 === 9, n % 11 === 3];
    const part = (cpu: number) => ({ cpu_millis: cpu * 1000, memory_bytes: cpu * 4 * GIB, disk_bytes: cpu * 10 * GIB });
    return {
      ...like,
      ...{ id: id(n), name: ["build", "arm", "machine-room-2-dedicated-builder", "home-nuc"][n % 4]! + `-${n + 1}`, pool: n % 3 ? "pool_shared" : "pool_acme", arch: n % 4 === 1 ? "aarch64" : "x86_64" },
      ...{ connected: !offline, draining, software: n % 13 === 5 ? "sentinel 0.1.9" : like.software, last_seen_ms: offline ? now - 5 * 3_600_000 : now - 2000, transport: offline ? null : like.transport },
      ...(draining ? { draining_since_ms: now - 20 * MINUTE } : null),
      ...{ capacity: part(cores) },
    };
  });
  books.elsewhere = Object.fromEntries(
    books.workers.map(({ id, connected, capacity }, n) => {
      const cores = capacity!.cpu_millis / 1000;
      const busy = !connected || n % 7 === 3 ? 0 : Math.max(cores === 128 ? 32 : 0, Math.round(cores * (((n * 29) % 90) / 100 + 0.1)));
      // In jobs of four cores, and one of the rest.
      return [id, Array.from({ length: Math.ceil(busy / 4) }, (_, i) => ({ cpu_millis: Math.min(4, busy - i * 4) * 1000, memory_bytes: Math.min(4, busy - i * 4) * 4 * GIB }))];
    }),
  );
  books.hosts = books.workers.map((worker): Host => {
    const size = { cpu_millis: worker.capacity!.cpu_millis, memory_bytes: worker.capacity!.memory_bytes, disk_bytes: worker.capacity!.disk_bytes! };
    return {
      ...twin,
      ...{ id: worker.id, pool: worker.pool, name: worker.name, arch: worker.arch, software: worker.software, connected: worker.connected, ready: worker.connected, last_seen_ms: worker.last_seen_ms, outdated: worker.software !== like.software },
      host: { ...twin.host!, reported: size, effective: size },
    };
  });
  if (books.workers[2]) crowd(state, books, 2, now);
  const said = `Prüfung der Wiederherstellung mit allen Bereitschaftsgruppen ${"und-ohne-Trennstelle".repeat(6)}`;
  state.onGithub.set(UGLY.uneven, Array.from({ length: 100 }, (_, n) => onGithub(n % 2 ? said : "GitHub Actions", n % 3 ? said : `<b>${n}</b>`, n % 5 ? "a_word_nobody_here_knows" : "success", 1_767_000_000_000, n * 97_000)));
  const waiting = state.runs.get(UGLY.waiting)!.run;
  books.queue.acme!.jobs.unshift(
    { job: waiting.jobs[0]!.id, name: "image", run: waiting.id, repo: "repo_infra", age_ms: 6 * MINUTE, reason: { code: "label_missing", arch: "aarch64", labels: ["machine-room-2-with-the-signing-hardware", "release"], nowhere: ["machine-room-2-with-the-signing-hardware", "release"], closest: { id: id(1), name: "arm-2", lacks: ["machine-room-2-with-the-signing-hardware", "release"] }, text: "no worker has the labels machine-room-2-with-the-signing-hardware or release" } },
    { job: waiting.jobs[1]!.id, name: "publish", run: waiting.id, repo: "repo_infra", age_ms: 6 * MINUTE, reason: { code: "dependency", text: "other jobs of the run have to end first" } },
  );
  books.queue.acme!.total += 2;
  // The machines are larger here, and the largest are taken.
  state.pipelines.set(LIVE, structuredClone(state.pipelines.get(LIVE)!));
  Object.assign(state.pipelines.get(LIVE)!.jobs.find(({ name }) => name === "build")!, { cpu_millis: 120_000, memory_bytes: 128 * GIB });
  state.pipelines.get(runId(4))!.jobs[0]!.cpu_millis = 144_000;
}

/** The worst a page about one machine can get: the longest names, every note, and more jobs than it lists. */
function crowd(state: World, books: Office, n: number, now: number) {
  const worker = books.workers[n]!;
  const host = books.hosts[n]!;
  const old = "sentinel 0.1.9";
  const name = "machine-room-2-rack-17-shelf-3-dedicated-builder-for-release-jobs-that-need-the-signing-hardware-of-the-operations-department-3";
  const size = { cpu_millis: 128_000, memory_bytes: 512 * GIB, disk_bytes: 1280 * GIB };
  books.elsewhere[REMOTE_WORKER] = books.elsewhere[worker.id]!;
  delete books.elsewhere[worker.id];
  Object.assign(worker, { id: REMOTE_WORKER, name, software: old, capacity: size, exposed: true, labels: Array.from({ length: 16 }, (_, i) => (i % 3 ? `label-${i}` : `machine-room-2-with-the-signing-hardware-${i}`)), cache_bytes: 1.9 * 1024 * GIB });
  worker.transport = { reconnects: 41_207, bytes_in: 91_000 * GIB, bytes_out: 120_000 * GIB, rtt_ns: 1_284_300_000 };
  Object.assign(host, { id: REMOTE_WORKER, name, software: old, outdated: true, source: "2001:db8:85a3:8d3:1319:8a2e:370:7348", isolation: ["container", "microvm", "native"] });
  host.missing_images = ["docker", "runner"].map((image) => `registry.internal.example.com/platform-team/mirrors/library/${image}@sha256:${"4f0a".repeat(16)}`);
  host.host = { ...host.host, reported: size, effective: size, exposed: true, over_cap: { over: true, cpu_millis: 12_500, memory_bytes: 96 * GIB, disk_bytes: 210 * GIB } };
  const titles = ["test (ubuntu-24.04, postgres 17, node 24, shard 12/32, with-the-payment-provider-sandbox)", "e2e", "prüfe-die-wiederherstellung-der-auftragsdatenbank-ohne-trennstelle", "build"];
  const runs = [...state.runs.values()].filter(({ run }) => run.jobs.some(({ attempt }) => attempt));
  books.ran[REMOTE_WORKER] = Array.from({ length: 70 }, (_, i) => {
    const { run } = runs[i % runs.length]!;
    const job = run.jobs.find(({ attempt }) => attempt)!;
    const from_ms = now - (i < 6 ? 25 - i * 4 : 1 + ((i * 7) % 29)) * MINUTE;
    const states: JobState[] = ["passed", "failed", "timed_out", "canceled", "infra_failed", "passed"];
    return { attempt: attemptId(9000 + i), job: job.id, name: titles[i % titles.length]!, run: run.id, repository: run.repository, state: i < 6 ? "running" : i % 9 === 8 ? null : states[i % states.length]!, cpu_millis: [16_000, 500, 4000, 32_000, 1000, 2000][i % 6]!, memory_bytes: 2 * GIB, from_ms, to_ms: i < 6 ? null : from_ms + (i % 5 ? (i % 11) * 7000 + 300 : 50_000) };
  });
}
