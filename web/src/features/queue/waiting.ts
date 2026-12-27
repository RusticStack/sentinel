import type { Work } from "@/api/aggregate.ts";
import type { RunSummary } from "@/api/types.ts";
import type { QueuedJob, WaitReason, Worker } from "@/api/work.ts";
import { capital, inWords } from "../../lib/in-words.ts";
import { cores } from "../../lib/amounts.ts";
import { bytes } from "../../lib/format.ts";
import { isStuck } from "./stuck.ts";

export interface Waiting {
  run: string;
  /** Null when it is not among the runs in hand. */
  known: RunSummary | null;
  age_ms: number;
  jobs: (QueuedJob & { /** Waiting alone will not end it. */ stuck: boolean })[];
  /** A job of it waits for what only somebody can change. */
  stuck: boolean;
}

/** What waits, by run: first the ones that waiting will not start, then the oldest. In a run the most telling job first. */
export function waitingOf({ queue = [], pending, active }: Work): Waiting[] {
  const known = new Map([pending, active].flatMap((page) => (page?.ok ? page.value.runs : [])).map((run) => [run.id, run]));
  const runs = new Map<string, Waiting>();
  for (const job of queue.flatMap((answer) => (answer.ok ? answer.value.jobs : []))) {
    let waiting = runs.get(job.run);
    if (!waiting) runs.set(job.run, (waiting = { run: job.run, known: known.get(job.run) ?? null, age_ms: 0, jobs: [], stuck: false }));
    const stuck = isStuck(job.reason.code);
    waiting.jobs.push({ ...job, stuck });
    waiting.age_ms = Math.max(waiting.age_ms, job.age_ms);
    waiting.stuck ||= stuck;
  }
  const rank = (job: Waiting["jobs"][number]) => (job.stuck ? 0 : job.reason.code === "dependency" ? 2 : 1);
  for (const { jobs } of runs.values()) jobs.sort((a, b) => rank(a) - rank(b));
  return [...runs.values()].sort((a, b) => Number(b.stuck) - Number(a.stuck) || b.age_ms - a.age_ms);
}

/** The page in one sentence. `total`: also what is not listed. `unread`: a queue is missing from it. */
export function sentenceOf(total: number, waiting: Waiting[], unread = false): string {
  if (!total) return "Nothing waits";
  const stuck = waiting.reduce((sum, { jobs }) => sum + jobs.filter((job) => job.stuck).length, 0);
  // The answer is cut at its oldest jobs, so there may be more of these.
  const least = !unread && waiting.reduce((sum, { jobs }) => sum + jobs.length, 0) < total ? "at least " : "";
  return `${unread ? `At least ${inWords(total)}` : capital(inWords(total))} ${total === 1 ? "job waits" : "jobs wait"}${stuck ? `, ${least}${inWords(stuck)} ${stuck === 1 ? "needs" : "need"} somebody` : ""}`;
}

export interface Size {
  cpu_millis: number;
  memory_bytes: number;
  disk_bytes?: number;
}

export interface Fit {
  text: string;
  /** `fits`: it would do. `busy`: it would, once it is free. `other`: it lacks something that is no size. */
  is: "fits" | "busy" | "other" | "small" | "away";
}

const ARCHS: Record<string, string> = { aarch64: "arm64", x86_64: "amd64" };
const archOf = (arch: string) => ARCHS[arch] ?? arch;
const RUNTIME = { container: " in a container", microvm: " in a microVM", native: " without isolation" };
const runtimeOf = ({ os, isolation }: WaitReason) => `${os === "windows" ? "Windows" : "Linux"}${RUNTIME[isolation as keyof typeof RUNTIME] ?? ""}`;
const both = (names: string[]) => names.join(", ").replace(/, ([^,]*)$/, " and $1");

/** What a job asks for beyond its size, as far as its reason speaks of it. */
export function kindOf(reason: WaitReason): string[] {
  const { code, arch, labels = [] } = reason;
  if (code === "runtime_missing") return [runtimeOf(reason)];
  return [...(arch ? [archOf(arch)] : []), ...(labels.length ? [`the ${labels.length === 1 ? "label" : "labels"} ${both(labels)}`] : [])];
}

/** What of it a worker lacks. */
export function lacksOf({ arch, labels }: Pick<Worker, "arch" | "labels">, reason: WaitReason): string[] {
  // It is the reason only when no worker has it.
  if (reason.code === "runtime_missing") return [runtimeOf(reason)];
  return [...(reason.arch && reason.arch !== arch ? [archOf(reason.arch)] : []), ...(reason.labels ?? []).filter((label) => !labels.includes(label))];
}

const PARTS = ["cpu_millis", "memory_bytes", "disk_bytes"] as const;
const amount = (part: (typeof PARTS)[number], n: number) => (part === "cpu_millis" ? cores(n) : `${bytes(n)} of ${part === "memory_bytes" ? "memory" : "disk"}`);

/** Whether a worker has room for a job, as far as sizes say. Why the job waits is the controller's to say. */
export function fitOf({ connected, draining, capacity, free }: Pick<Worker, "connected" | "draining" | "capacity" | "free">, needs: Size): Fit {
  if (!connected) return { is: "away", text: "Offline" };
  if (!capacity) return { is: "away", text: "Its size is not known yet" };
  const short = (of: Size) => PARTS.flatMap((part) => (needs[part] && of[part] !== undefined && of[part] < needs[part] ? [amount(part, needs[part] - of[part])] : []));
  const small = short(capacity);
  if (small.length) return { is: "small", text: `${small.join(" and ")} short` };
  if (draining) return { is: "away", text: "Draining" };
  const taken = short(free);
  return taken.length ? { is: "busy", text: `Busy, ${taken.join(" and ")} short now` } : { is: "fits", text: "Has room" };
}

const ORDER: Fit["is"][] = ["fits", "busy", "other", "small", "away"];
/** The nearest first. */
export function fitsOf(workers: Worker[], needs: Size, reason: WaitReason): { worker: Worker; fit: Fit }[] {
  const lacking = ({ capacity }: Worker) => (capacity ? needs.cpu_millis / Math.max(1, capacity.cpu_millis) + needs.memory_bytes / Math.max(1, capacity.memory_bytes) : 0);
  return workers
    .map((worker) => {
      const fit = fitOf(worker, needs);
      const lacks = lacksOf(worker, reason);
      return { worker, lacks: lacks.length, fit: fit.is === "away" || !lacks.length ? fit : { is: "other" as const, text: `Lacks ${both(lacks)}${fit.is === "small" ? `, ${fit.text}` : ""}` } };
    })
    .sort((a, b) => ORDER.indexOf(a.fit.is) - ORDER.indexOf(b.fit.is) || a.lacks - b.lacks || lacking(a.worker) - lacking(b.worker))
    .map(({ worker, fit }) => ({ worker, fit }));
}
