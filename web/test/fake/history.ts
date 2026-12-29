/** Two weeks of work in one repository, for the pages that look back: a job that got slower, a failure that stays, one that comes and goes, and mornings on which jobs wait. */
import type { FailureReason } from "../../src/api/types.ts";
import type { Comparison, Durations, JobDurations, Phase, Sample } from "../../src/api/work.ts";
import { attemptId, type HeldJob, type HeldRun, job, pull, push, run, type World } from "./data.ts";
import { GrowingLog } from "./log.ts";

const HOUR = 3_600_000;
const WORK: [subject: string, author: string][] = [
  ["Claim deliveries by lease", "Priya Raman"],
  ["Read deliveries from the outbox in one transaction", "Mina Haddad"],
  ["Bump the toolchain", "renovate[bot]"],
  ["Say which pool a job waits for", "Rui Tavares"],
  ["Keep the log of a job that was canceled", "Dana Okafor"],
  ["Test every store against a full disk", "Mina Haddad"],
];

export interface Past {
  runs?: number;
  /** More jobs beside the four, such as those of a matrix. */
  cells?: number;
}

/** Its oldest runs give way, so that one story is told. */
export function addPast(state: World, { runs = 100, cells = 0 }: Past = {}) {
  const now = Date.now();
  for (const [id, { run }] of state.runs) if (run.repo === "repo_app" && run.created_ms < now - 4 * HOUR) state.runs.delete(id);
  // Slower from the run that brought these tests.
  const slower = runs - Math.round(runs * 0.4);
  for (let i = 0; i < runs; i++) {
    const n = 2000 + i;
    const created = now - 5 * HOUR - (runs - 1 - i) * 3.1 * HOUR;
    const noise = (k: number) => (((i * 31 + k * 17) % 19) - 9) / 9;
    const crowded = i % 8 === 5;
    const wait = (k: number) => (crowded ? 70 + 25 * k + 20 * noise(k) : 1.2 + 0.8 * noise(k));
    const change = i % 3 === 1;
    const broken = !change && i >= runs - 5;
    const flaky = i % 17 === 8;
    const fails = (name: string) => (name === "build" ? broken : name === "test" ? flaky : name === "lint" ? change && i % 25 === 4 : false);
    const jobs: HeldJob[] = [];
    let ended = 0;
    const add = (name: string, after: number, ready: number, steps: number) => {
      const k = jobs.length;
      const start = after + Math.max(0.2, wait(k));
      const work = start + ready + noise(k + 3);
      const end = work + (fails(name) ? steps * 0.6 : steps * (1 + noise(k + 7) * 0.05));
      const made = job(3000 + i * (4 + cells) + k, name, fails(name) ? "failed" : "passed", created, [after, start, work, end - 0.6, end], fails(name) ? { failure_class: "step_failed" } : {});
      jobs.push(made);
      if (fails(name)) tell(state, made);
      ended = Math.max(ended, end);
      return end;
    };
    const lint = add("lint", 0, 5, 33);
    if (!fails("lint")) {
      add("test", lint, 9, i >= slower ? 168 : 121);
      const build = add("build", lint, 7, 96);
      for (let c = 0; c < cells; c++) add(`e2e (${["chromium", "firefox", "webkit"][c % 3]}, shard ${c + 1}/${cells})`, build, 11, 60 + ((c * 23) % 70));
      if (!jobs.some(({ state }) => state === "failed")) add("deploy", Math.max(build, ended), 4, 18);
    }
    const [subject, author] = i === slower ? WORK[5]! : i === runs - 5 ? (["Build the images for arm64 too", "Rui Tavares"] as const) : WORK[i % 5]!;
    const origin = change ? pull(300 + i, `change-${i}`, subject, author.split(" ")[0]!.toLowerCase()) : push("main", subject, author);
    const made: HeldRun = run(n, "repo_app", jobs.some(({ state }) => state === "failed") ? "failed" : "passed", created, origin, jobs, { number: 860 - runs + i });
    state.runs.set(made.id, { run: made, version: 1 });
  }
}

const SAID: Record<string, Partial<FailureReason> & { log: string }> = {
  build: { kind: "message", step: { index: 1, id: "compile", outcome: "failed", exit_code: 101, signal: null }, message: "linking with `cc` failed: exit status: 1", path: "crates/worker/build.rs", line: 41, log: "   Compiling worker v0.2.0\nerror: linking with `cc` failed: exit status: 1\n" },
  test: { kind: "values", step: { index: 1, id: "unit tests", outcome: "failed", exit_code: 101, signal: null }, message: "assertion `left == right` failed: a retried delivery must not start a second run", test: "delivery::tests::a_retry_starts_one_run", path: "crates/intake/src/delivery.rs", line: 214, log: "test delivery::tests::a_retry_starts_one_run ... FAILED\nassertion `left == right` failed: a retried delivery must not start a second run\n" },
  lint: { kind: "message", step: { index: 0, id: "clippy", outcome: "failed", exit_code: 101, signal: null }, message: "error: unused variable: `fence`", path: "crates/store/src/dispatch.rs", line: 88, log: "    Checking store v0.2.0\nerror: unused variable: `fence`\n" },
};

function tell(state: World, { attempt, name }: HeldJob) {
  const { log, ...reason } = SAID[name]!;
  state.logs.set(attempt!, new GrowingLog().add(reason.step!.index, log).finish());
  state.reasons.set(attempt!, { attempt: attempt!, kind: "message", step: null, message: null, test: null, path: null, line: null, values: [], log_seq: 1, log_line: 2, end_line: 2, hint: null, group: name, ...reason });
}

const phasesOf = ({ name, timestamps: { leased_ms, running_ms, finalizing_ms, terminal_ms } }: HeldJob): Partial<Record<Phase, number>> | null => {
  if (!leased_ms || !running_ms || !terminal_ms) return null;
  const ready = (running_ms - leased_ms) * 1e6;
  const done = (terminal_ms - (finalizing_ms ?? terminal_ms)) * 1e6;
  // Only the tests need a database beside them.
  const services = name === "test" ? { services: ready * 0.3 } : null;
  return { checkout: ready * 0.5, checkout_fetch: ready * 0.3, checkout_materialize: ready * 0.2, image_pull: ready * 0.1, container_start: ready * (services ? 0.1 : 0.4), ...services, steps: (terminal_ms - running_ms) * 1e6 - done, finalize: done };
};
const sampleOf = (of: HeldRun, held: HeldJob): Sample | null => {
  const timings_ns = phasesOf(held);
  return timings_ns && held.attempt ? { run: of.id, number: of.number, attempt: held.attempt, fence: held.fence, created_ms: of.created_ms, timings_ns, total_ns: (held.timestamps.terminal_ms! - held.timestamps.leased_ms!) * 1e6 } : null;
};
const ranked = (values: number[], share: number) => values.toSorted((a, b) => a - b)[Math.ceil(values.length * share) - 1]!;
const percentiles = (values: number[]) => (values.length ? { count: values.length, p50_ns: ranked(values, 0.5), p95_ns: ranked(values, 0.95) } : null);

/** `GET …/durations`: of every attempt that ended, whether it passed or not. */
export function durationsOf(state: World, repository: string, requested: number, wanted: string | null): Durations {
  const newest = [...state.runs.values()].map(({ run }) => run).filter((run) => `${run.repository.tenant}/${run.repository.name}` === repository).sort((a, b) => b.created_ms - a.created_ms).slice(0, requested);
  const jobs = new Map<string, { attempts: number; samples: Sample[] }>();
  for (const run of newest) {
    for (const held of run.jobs) {
      if (!held.attempt || (wanted && held.name !== wanted)) continue;
      const of = jobs.get(held.name) ?? { attempts: 0, samples: [] };
      const sample = held.terminal ? sampleOf(run, held) : null;
      of.attempts += 1;
      if (sample) of.samples.push(sample);
      jobs.set(held.name, of);
    }
  }
  return {
    window: { requested, runs: newest.length, oldest_ms: newest.at(-1)?.created_ms ?? null, newest_ms: newest[0]?.created_ms ?? null },
    jobs: [...jobs].map(([job, { attempts, samples }]): JobDurations => {
      const phases = [...new Set(samples.flatMap(({ timings_ns }) => Object.keys(timings_ns) as Phase[]))];
      return { job, attempts, total: percentiles(samples.map(({ total_ns }) => total_ns!)), phases: Object.fromEntries(phases.map((phase) => [phase, percentiles(samples.map(({ timings_ns }) => timings_ns[phase]!))!])), ...(wanted ? { samples } : null) };
    }),
    truncated: false,
    unreadable: 1,
  };
}

/** `GET …/compare`. Null for an attempt that is not there. */
export function comparisonOf(state: World, base: string | null, head: string | null): Comparison | null {
  const find = (attempt: string | null) => [...state.runs.values()].flatMap(({ run }) => run.jobs.flatMap((held) => (held.attempt === attempt && attempt ? [{ name: held.name, sample: sampleOf(run, held) }] : [])))[0];
  const [before, after] = [find(base), find(head)];
  if (!before?.sample || !after?.sample) return null;
  const delta = Object.fromEntries((Object.keys(after.sample.timings_ns) as Phase[]).map((phase) => [phase, after.sample!.timings_ns[phase]! - before.sample!.timings_ns[phase]!]));
  return { job: after.name, base: { ...before.sample, present: true }, head: { ...after.sample, present: true }, delta_ns: { ...delta, total: after.sample.total_ns! - before.sample.total_ns! } };
}

/** Attempts of its test job, of a run before it got slower and of one after. */
export const PAST_ATTEMPTS = { before: attemptId(3000 + 60 * 4 + 1), after: attemptId(3000 + 90 * 4 + 1) };
