/**
 * What lists, dashboards and the run page read beside a run itself: its times, its usual time, why it failed, how the
 * repositories do, what a worker ran, the outline of a log, lines of a file. Worked out from the world where it can be.
 */
import type { FailureReason, JobShape, LogOutline, Outcome, RepositoriesSummary, RepositorySummary, Run, RunHistogram, RunSummary, RunTimes, Summaries } from "../../src/api/types.ts";
import type { Host } from "../../src/api/administration.ts";
import type { Worker, WorkerJob } from "../../src/api/work.ts";
import { again, FAILED as FAILED_RUN, type HeldJob, type HeldRun, type World } from "./data.ts";
import type { FakeLog } from "./log.ts";
import type { Asked, Office } from "./office.ts";

const MINUTE = 60_000;
const DAY = 86_400_000;
const LIVE = ["pending", "active"];
const FAILED = ["allowed_failure", "failed", "timed_out", "infra_failed"];

const median = (values: number[]) => values.sort((a, b) => a - b)[Math.floor(values.length / 2)] ?? null;
const queued = (run: HeldRun) => run.queued_ms ?? run.created_ms;
const finished = (run: HeldRun) => (LIVE.includes(run.state) ? null : run.jobs.reduce<number | null>((last, { timestamps }) => Math.max(last ?? 0, timestamps.terminal_ms ?? 0) || null, null));
const took = (run: HeldRun) => {
  const end = finished(run);
  return end === null ? null : end - queued(run);
};

function usualOf(state: World, run: HeldRun): { run: number | null; jobs: Record<string, number | null> } {
  const said = state.usual.get(run.id);
  if (said !== undefined) return said ?? { run: null, jobs: {} };
  const before = [...state.runs.values()]
    .map((held) => held.run)
    .filter((each) => each.repo === run.repo && each.pipeline === run.pipeline && each.trigger === run.trigger && each.state === "passed" && each.created_ms < run.created_ms)
    .sort((a, b) => b.created_ms - a.created_ms)
    .slice(0, 20);
  if (before.length < 3) return { run: null, jobs: {} };
  const lengths = (name: string) =>
    before.flatMap(({ jobs }) => jobs.filter((job) => job.name === name && job.timestamps.leased_ms).map(({ timestamps }) => timestamps.terminal_ms! - timestamps.leased_ms!));
  return { run: median(before.map((each) => took(each)!)), jobs: Object.fromEntries(run.jobs.map(({ name }) => [name, median(lengths(name))])) };
}

function reasonOf(state: World, job: HeldJob): FailureReason | null {
  if (![...FAILED, "allowed_failure"].includes(job.state) || !job.attempt || state.unread.has(job.attempt)) return null;
  const said = state.reasons.get(job.attempt);
  const log = state.logs.get(job.attempt);
  if (said || !log || log.expired_ms) return said ?? null;
  const step = state.failures.get(job.attempt)?.failed_step ?? null;
  const all: { text: string; seq: number; line: number }[] = [];
  for (let seq = Math.max(1, log.last() - 200); seq <= log.last(); seq++) {
    const frame = log.frame(seq);
    if (!frame || (step && frame.step !== step.index)) continue;
    frame.text.replace(/\n$/, "").split("\n").forEach((text, i) => text.trim() && all.push({ text, seq, line: log.lineAt(seq) + i }));
  }
  // As the controller looks for it: among the last lines, one with a form that tools give an error. None after a timeout.
  const told = step && step.outcome !== "failed" ? undefined : all.slice(-20).findLast(({ text }) => /(^|\s)(error|fatal)(\[\w+\])?:|: (command )?not found$/i.test(text));
  return { attempt: job.attempt, kind: "output", step, message: null, test: null, path: null, line: null, values: [], log_seq: told?.seq ?? null, log_line: told?.line ?? null, end_line: all.at(-1)?.line ?? null, hint: null, group: `output-${step?.id}-${step?.exit_code}` };
}

function times(state: World, run: HeldRun): RunTimes {
  const leases = run.jobs.flatMap(({ timestamps }) => (timestamps.leased_ms && timestamps.leased_ms >= queued(run) ? [timestamps.leased_ms] : []));
  return { queued_ms: queued(run), started_ms: leases.length ? Math.min(...leases) : null, finished_ms: finished(run), usual_ms: usualOf(state, run).run, head_ref: run.head_ref ?? null };
}

function shape(run: HeldRun, { name, state, terminal, timestamps }: HeldJob): JobShape {
  const since = queued(run);
  // From a round before this one.
  if (timestamps.terminal_ms && timestamps.terminal_ms < since) return [name, state, null, null, null, null];
  const at = (ms: number | null) => (ms === null ? null : ms - since);
  return [name, state, at(timestamps.queued_ms), at(timestamps.leased_ms), at(timestamps.running_ms), at(timestamps.terminal_ms ?? (terminal ? finished(run) : null))];
}

/** A row of a list of runs, with the parts that `include` names. */
export function row(state: World, run: HeldRun, include: string[]): RunSummary {
  const { id, number, repository, sha, ref, pr, subject, author, created_ms, state: is, trigger, pipeline } = run;
  const real = run.jobs.filter((job) => FAILED.includes(job.state));
  const failed = real.length ? real : run.jobs.filter((job) => job.state === "allowed_failure");
  const reason = is !== "active" && failed[0] ? reasonOf(state, failed[0]) : null;
  return {
    ...{ id, number, repository, sha, ref, pr, subject, author, created_ms, state: is, trigger, pipeline },
    waits_for_approval: run.jobs.some(({ approval }) => approval?.state === "waiting"),
    ...times(state, run),
    ...(include.includes("jobs") ? { jobs: run.jobs.slice(0, 64).map((job) => shape(run, job)) } : null),
    ...(include.includes("failure") ? { failure: reason && { ...reason, job: { id: failed[0]!.id, name: failed[0]!.name }, failed_jobs: failed.length } } : null),
  };
}

/** The workers that the world's jobs are spread over. A test says itself what is on the ones in `ran`. */
const crew = (books: Office) => books.workers.filter((worker) => worker.connected && worker.capacity && !books.ran[worker.id] && !worker.held_off_until_ms && books.hosts.find(({ id }) => id === worker.id)?.ready !== false);

/** Where each attempt that runs is: on a worker with room for it, as the dispatcher would have it. */
function placed(state: World, books: Office): Map<string, Office["workers"][number]> {
  const workers = crew(books);
  const free = new Map(workers.map(({ id, capacity }) => [id, capacity!.cpu_millis - (books.elsewhere[id] ?? []).reduce((sum, job) => sum + job.cpu_millis, 0)]));
  const places = new Map<string, Office["workers"][number]>();
  for (const { run } of state.runs.values()) {
    for (const { attempt, name, timestamps } of run.jobs) {
      if (!attempt || !timestamps.leased_ms || timestamps.terminal_ms) continue;
      const { cpu_millis } = sizeOf(state, run.id, name);
      const from = Number(attempt.slice(-6)) % workers.length;
      const worker = [...workers.slice(from), ...workers.slice(0, from)].find(({ id }) => free.get(id)! >= cpu_millis);
      if (!worker) continue;
      free.set(worker.id, free.get(worker.id)! - cpu_millis);
      places.set(attempt, worker);
    }
  }
  return places;
}

function sizeOf(state: World, run: string, name: string) {
  const { cpu_millis = 2000, memory_bytes = 2 ** 31 } = state.pipelines.get(run)?.jobs.find((job) => job.name === name) ?? {};
  return { cpu_millis, memory_bytes };
}

const workerOf = (books: Office, places: ReturnType<typeof placed>, attempt: string) => {
  const workers = crew(books);
  return places.get(attempt) ?? workers[Number(attempt.slice(-6)) % workers.length] ?? null;
};

/** What a worker ran since then, oldest first. */
function ranOn(state: World, books: Office, worker: Office["workers"][number], since_ms: number, now: number): WorkerJob[] {
  const places = placed(state, books);
  const jobs = books.ran[worker.id] ?? [...state.runs.values()].flatMap(({ run }) => {
    return run.jobs.flatMap((job): WorkerJob[] => {
      const { leased_ms, terminal_ms } = job.timestamps;
      if (!job.attempt || !leased_ms || (terminal_ms ?? now) < since_ms || workerOf(books, places, job.attempt) !== worker) return [];
      return [{ attempt: job.attempt, job: job.id, name: job.name, run: run.id, repository: run.repository, state: job.state, ...sizeOf(state, run.id, job.name), from_ms: leased_ms, to_ms: terminal_ms }];
    });
  });
  return jobs.sort((x, y) => x.from_ms - y.from_ms);
}

const DISK = 10 * 2 ** 30;
const together = (jobs: { cpu_millis: number; memory_bytes: number }[]) => ({
  cpu_millis: jobs.reduce((sum, job) => sum + job.cpu_millis, 0),
  memory_bytes: jobs.reduce((sum, job) => sum + job.memory_bytes, 0),
  disk_bytes: jobs.length * DISK,
});

/** A worker as a platform administrator reads it: what it holds is what its jobs hold, everybody's. */
export function wholeWorker(state: World, books: Office, { pool: _, ...worker }: Office["workers"][number]): Worker {
  const now = Date.now();
  const jobs = [...ranOn(state, books, books.workers.find(({ id }) => id === worker.id)!, now, now).filter(({ to_ms }) => to_ms === null), ...(books.elsewhere[worker.id] ?? [])];
  const held = together(jobs);
  const { capacity } = worker;
  const free = capacity && { cpu_millis: Math.max(0, capacity.cpu_millis - held.cpu_millis), memory_bytes: Math.max(0, capacity.memory_bytes - held.memory_bytes), disk_bytes: Math.max(0, capacity.disk_bytes! - held.disk_bytes) };
  return { ...worker, held_attempts: jobs.length, held, free };
}

/** Its record at the platform: the same amounts, against the limits set there. */
export function hostOf(state: World, books: Office, host: Host): Host {
  const worker = books.workers.find(({ id }) => id === host.id);
  if (!worker) return host;
  const reserved = wholeWorker(state, books, worker).held;
  const over = (part: "cpu_millis" | "memory_bytes" | "disk_bytes") => Math.max(0, reserved[part]! - host.host.effective![part]!);
  const [cpu_millis, memory_bytes, disk_bytes] = [over("cpu_millis"), over("memory_bytes"), over("disk_bytes")];
  return { ...host, host: { ...host.host, reserved: { cpu_millis: reserved.cpu_millis, memory_bytes: reserved.memory_bytes, disk_bytes: reserved.disk_bytes! }, over_cap: { over: cpu_millis + memory_bytes + disk_bytes > 0, cpu_millis, memory_bytes, disk_bytes } } };
}

/** A worker as an organization's member reads it: that organization's own jobs, and nothing that others' work moves. */
export function ownPart(state: World, books: Office, worker: Office["workers"][number], slug: string): Worker {
  const { pool: _, transport: _t, cache_bytes: _c, host_workers: _h, free: _f, held_off_until_ms: _o, capacity, ...rest } = worker;
  const own = ranOn(state, books, worker, Date.now(), Date.now()).filter(({ to_ms, repository }) => to_ms === null && repository.tenant === slug);
  const { disk_bytes: _d, ...held } = together(own);
  if (!capacity) return { ...rest, held_attempts: own.length, held };
  const { cpu_millis, memory_bytes } = capacity;
  const free = { cpu_millis: Math.max(0, cpu_millis - held.cpu_millis), memory_bytes: Math.max(0, memory_bytes - held.memory_bytes) };
  return { ...rest, held_attempts: own.length, held, free, capacity: { cpu_millis, memory_bytes } };
}

/** A run as its own page reads it. */
export function whole(state: World, books: Office, run: HeldRun): Run {
  const usual = usualOf(state, run);
  const places = placed(state, books);
  return {
    ...run,
    ...times(state, run),
    on_github: state.onGithub.get(run.id) ?? [],
    jobs: run.jobs.map((job) => {
      const worker = job.attempt ? workerOf(books, places, job.attempt) : null;
      return {
        ...job,
        worker: worker && { id: worker.id, name: worker.name },
        usual_ms: usual.jobs[job.name] ?? null,
        failure: reasonOf(state, job),
        failure_pending: job.attempt !== null && state.unread.has(job.attempt),
      };
    }),
  };
}

function summaries(state: World): RepositorySummary[] {
  if (state.summaries) return state.summaries;
  const today = Math.floor(Date.now() / DAY) * DAY;
  return Object.entries(state.repositories)
    .flatMap(([tenant, repos]) =>
      repos.map(({ id, name }): RepositorySummary => {
        const all = [...state.runs.values()].map(({ run }) => run).filter((run) => run.repo === id).sort((a, b) => a.created_ms - b.created_ms);
        const main = all.filter((run) => run.pr === null && run.ref === "refs/heads/main" && !LIVE.includes(run.state) && run.state !== "skipped");
        const passed = main.filter((run) => run.state === "passed" || run.state === "allowed_failure").map((run) => took(run)!);
        const days = Array.from({ length: 14 }, (_, i) => today - (14 - i) * DAY).flatMap((day_ms) => {
          const on = main.filter((run) => finished(run)! >= day_ms && finished(run)! < day_ms + DAY);
          const good = on.filter((run) => run.state === "passed" || run.state === "allowed_failure").map((run) => took(run)!);
          return on.length ? [{ day_ms, median_ms: good.length < 3 ? null : median(good), passed: good.length, failed: on.filter((run) => ["failed", "timed_out"].includes(run.state)).length }] : [];
        });
        // Like the controller: the median of the days' medians of one week against the week before.
        const week = (from: number, to: number) => {
          const medians = days.flatMap(({ day_ms, median_ms }) => (day_ms >= today - from * DAY && day_ms < today - to * DAY && median_ms !== null ? [median_ms] : []));
          return medians.length ? median(medians) : null;
        };
        // The controller takes the worst of the pushes and the schedule; here the newest push will do.
        const judged = main.findLast((run) => run.trigger !== "schedule" && run.trigger !== "manual") ?? main.at(-1);
        return {
          ...{ id, repository: { tenant, name }, branch: all.length ? "main" : null, pipeline: main.at(-1)?.pipeline ?? null, state: (judged?.state as Outcome) ?? null, instead: null, by: judged ? { run: judged.id, trigger: judged.trigger === "schedule" || judged.trigger === "manual" ? judged.trigger : "push" } : null },
          last_run_ms: all.at(-1)?.created_ms ?? null,
          usual_ms: passed.length < 3 ? null : median(passed.slice(-20)),
          results: main.slice(-60).map((run) => [run.state as Outcome, took(run)]),
          days,
          change_ms: week(7, 0) === null || week(14, 7) === null ? null : week(7, 0)! - week(14, 7)!,
          unstarted: state.unstarted.get(id) ?? null,
        };
      }),
    )
    .sort((a, b) => (b.last_run_ms ?? 0) - (a.last_run_ms ?? 0));
}

/** When the controller stored a frame: quick at first, then a long silence, then quick again. */
function outline(log: FakeLog, attempt: string, job: HeldJob | undefined, wanted: number): LogOutline {
  if (log.expired_ms) return { attempt, complete: true, expired_ms: log.expired_ms, lines: 0, bytes: 0, points: [] };
  const last = log.last();
  const from = job?.timestamps.running_ms ?? Date.now() - MINUTE;
  const length = (job?.timestamps.terminal_ms ?? Date.now()) - from;
  const points: LogOutline["points"] = [];
  let bytes = 0;
  const every = Math.max(1, Math.ceil(last / wanted));
  for (let seq = every; seq < last + every; seq += every) {
    const at = Math.min(seq, last);
    const frame = log.frame(at);
    if (!frame) continue;
    bytes += (frame.text.length + 18) * every;
    const share = at / last;
    points.push([at, log.lineAt(at) + frame.text.split("\n").length - 2, bytes, Math.round(from + length * (share < 0.6 ? share * 0.5 : 0.65 + (share - 0.6) * 0.875)), frame.step]);
  }
  return { attempt, complete: log.complete, lines: points.at(-1)?.[1] ?? 0, bytes, points };
}

/** Answers a request about this part, or says that it is not for it. */
export function read(state: World, books: Office, { method, parts, query, body, send, refuse }: Asked): boolean {
  const [area = "", a = "", b = "", c = ""] = parts;
  const now = Date.now();
  const ok = (value: unknown) => (send(200, value), true);
  const no = (status: number, code: string, message: string, details?: object) => (refuse(status, code, message, details), true);
  const jobOf = (attempt: string) => [...state.runs.values()].flatMap(({ run }) => run.jobs.map((job) => ({ run, job }))).find(({ job }) => job.attempt === attempt);

  if (area === "repositories" && a === "summary") {
    const every = summaries(state);
    const wanted = (query.get("q") ?? "").toLowerCase();
    const found = every.filter(({ repository: { tenant, name } }) => (!query.has("tenant") || tenant === query.get("tenant")) && `${tenant}/${name}`.toLowerCase().includes(wanted));
    const byStanding = query.get("order") === "standing";
    const rank = ({ state, instead }: RepositorySummary) => (state === null ? (instead ? 2 : 3) : ["failed", "timed_out", "infra_failed"].includes(state) ? 0 : 1);
    if (byStanding) found.sort((a, b) => rank(a) - rank(b));
    const count = (of: RepositorySummary[]) => ({ failing: of.filter((each) => rank(each) === 0).length, not_failing: of.filter((each) => rank(each) === 1).length, unnamed: of.filter((each) => rank(each) === 2).length, none: of.filter((each) => rank(each) === 3).length, unread: 0 });
    // The controller's marks where a repository stands; here the number of those before it will do.
    const from = Number(query.get("after") ?? 0);
    const to = from + Math.min(500, Number(query.get("limit") ?? 12));
    return ok({
      repositories: query.get("brief") === "true" ? found.slice(from, to).map(({ results: _, days: __, change_ms: ___, unstarted: ____, ...rest }) => rest as RepositorySummary) : found.slice(from, to),
      total: found.length,
      next: to < found.length ? String(to) : null,
      ...(byStanding ? { standing: count(found), organizations: Object.keys(state.repositories).sort().map((tenant) => ({ tenant, ...count(every.filter(({ repository }) => repository.tenant === tenant)) })) } : null),
    } satisfies RepositoriesSummary);
  }
  if (area === "repositories" && a && !b) {
    const [slug, held] = Object.entries(state.repositories).flatMap(([slug, all]) => all.map((each) => [slug, each] as const)).find(([, { id }]) => id === a) ?? [];
    if (!slug || !held) return no(404, "not_found", "not found");
    const none: RepositorySummary = { id: held.id, repository: { tenant: slug, name: held.name }, branch: null, pipeline: null, state: null, instead: null, by: null, last_run_ms: null, usual_ms: null, results: [], days: [], change_ms: null, unstarted: null };
    return ok(summaries(state).find(({ id }) => id === a) ?? none);
  }
  if (area === "runs" && a === "histogram") {
    const count = Number(query.get("buckets") ?? 96);
    const since_ms = Number(query.get("since_ms") ?? now - DAY);
    const bucket_ms = Math.ceil((now - since_ms) / count);
    // The last one also holds what is newer.
    const buckets: RunHistogram["buckets"] = Array.from({ length: count }, (_, i) => ({ ...state.histogram?.[i] }));
    const repository = query.get("repository");
    for (const { run } of state.histogram ? [] : state.runs.values()) {
      const bucket = buckets[Math.min(count - 1, Math.floor((run.created_ms - since_ms) / bucket_ms))];
      if (bucket && (!repository || repository === `${run.repository.tenant}/${run.repository.name}`)) bucket[run.state] = (bucket[run.state] ?? 0) + 1;
    }
    return ok({ since_ms, until_ms: since_ms + bucket_ms * count, bucket_ms, buckets } satisfies RunHistogram);
  }
  if (area === "runs" && b === "rerun" && method === "POST") {
    const held = state.runs.get(a);
    if (!held) return no(404, "not_found", "not found");
    if (!["failed", "all"].includes(body.jobs)) return no(400, "invalid_request", "jobs must be \"failed\" or \"all\"");
    const failed = held.run.jobs.filter(({ state }) => (body.jobs === "all" ? state !== "skipped" : FAILED.includes(state) && state !== "allowed_failure"));
    if (!failed.length) return no(409, "conflict", "no job of this run failed", { reason: "nothing_failed" });
    const none = { leased_ms: null, preparing_ms: null, running_ms: null, finalizing_ms: null, terminal_ms: null };
    for (const job of failed) {
      again(job, { user_id: state.me.user, display_name: state.me.display_name });
      Object.assign(job, { state: "queued", terminal: false, attempt: null, log_state: null, failure_class: null, timestamps: { ...none, queued_ms: now } });
    }
    for (const job of held.run.jobs) if (job.state === "skipped") Object.assign(job, { state: "blocked", terminal: false, timestamps: { ...none, queued_ms: null } });
    if (!LIVE.includes(held.run.state)) held.run.queued_ms = now;
    held.run.state = "active";
    held.version++;
    return ok({ run: a, jobs: failed.map(({ id, state }) => ({ id, state })) });
  }
  if (area === "workers" && b === "jobs") {
    const worker = books.workers.find(({ id }) => id === a);
    if (!worker) return no(404, "not_found", "not found");
    const since_ms = Number(query.get("since_ms") ?? now - 30 * MINUTE);
    const jobs = ranOn(state, books, worker, since_ms, now);
    const others = state.me.super_admin ? (books.elsewhere[worker.id] ?? []) : [];
    return ok({ worker: { id: worker.id, name: worker.name }, since_ms, now_ms: now, jobs: jobs.slice(-500), truncated: jobs.length > 500, others: { jobs: others.length, cpu_millis: together(others).cpu_millis } });
  }
  if (area === "attempts" && b === "logs" && c === "outline") {
    const log = state.logs.get(a);
    if (!log) return no(404, "not_found", "not found");
    return ok(outline(log, a, jobOf(a)?.job, Math.min(2000, Math.max(16, Number(query.get("points") ?? 512)))));
  }
  if (area === "attempts" && b === "source") {
    const found = jobOf(a);
    const { path, line } = (found && reasonOf(state, found.job)) ?? {};
    const lines = path && state.files.get(path);
    if (!found || !path || !line || !lines || line > lines.length) return no(404, "not_found", "the attempt's failure names no file and line of its commit");
    const first_line = Math.max(1, line - 5);
    return ok({ attempt: a, sha: found.run.sha, path, line, first_line, lines: lines.slice(first_line - 1, line + 5).map((text) => text.slice(0, 512)), total_lines: lines.length });
  }
  return false;
}

/** What two steps of the failed run wrote about themselves; the other runs wrote nothing. */
export function summariesOf(run: HeldRun, only: string | null): Summaries {
  const texts: Record<string, string[]> = {
    test: [
      '<h4>211 of 212 tests passed</h4><table><thead><tr><th>Suite</th><th data-align="right">Passed</th><th data-align="right">Failed</th></tr></thead><tr><td><code>intake</code></td><td data-align="right">140</td><td data-align="right">1</td></tr><tr><td><code>store</code></td><td data-align="right">71</td><td data-align="right">0</td></tr></table>',
      '<p>Coverage is <strong>87.4 %</strong>, <em>0.2 points</em> less than on main. <a href="https://ci.example/coverage" target="_blank" rel="nofollow noopener noreferrer">Full report</a></p><ul><li>☑ unit</li><li>☐ browser</li></ul><pre><code>cargo llvm-cov --workspace\n</code></pre>',
    ],
  };
  const jobs = run.id === FAILED_RUN ? run.jobs.filter(({ name, attempt }) => attempt && texts[name] && (only ?? name) === name) : [];
  return {
    tenant: run.repository.tenant,
    untrusted: true,
    jobs: jobs.map(({ id, name, attempt }) => ({ job: id, name, attempt: attempt!, bytes: 400, steps: texts[name]!.map((html, index) => ({ index, id: `step-${index}`, bytes: 200, html })) })),
  };
}
