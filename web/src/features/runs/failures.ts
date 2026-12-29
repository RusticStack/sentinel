import type { Opened } from "@/api/aggregate.ts";
import type { FailureReason, Job, JobId, RunSummary } from "@/api/types.ts";
import { hasError, isFailure, lookOf } from "../../lib/states.ts";
import { plain, settled } from "../logs/ansi.ts";

/** A matrix names its jobs `test (linux, stable)`: what stands before the bracket is the group, the rest is the cell. */
export function cellOf(name: string): { group: string; values: string | null } {
  const at = name.indexOf(" (");
  return at > 0 && name.endsWith(")") ? { group: name.slice(0, at), values: name.slice(at + 2, -1) } : { group: name, values: null };
}

/** Fewer jobs than this with one name are listed by themselves. */
export const MATRIX = 3;

/** How a step or a job ended, where nothing more is known: "exit code 101". */
export function endOf(step: FailureReason["step"]): string | null {
  if (!step) return null;
  if (step.exit_code !== null) return `exit code ${step.exit_code}`;
  if (step.signal !== null) return `killed by signal ${step.signal}`;
  if (step.outcome === "out_of_memory") return "out of memory";
  if (step.outcome === "timed_out") return "stopped at its time limit";
  return null;
}

const firstLine = (text: string) => text.trimStart().split("\n", 1)[0]!.trim();

/** Why a run failed, in one line of a list: "test, 3 of 32 failed: assertion failed". Null when nothing is known. */
export function reasonLine({ failure, jobs = [] }: Pick<RunSummary, "failure" | "jobs">): string | null {
  if (!failure) return null;
  const { group } = cellOf(failure.job.name);
  const said = (failure.message && firstLine(failure.message)) || endOf(failure.step);
  const cells = jobs.filter(([name]) => cellOf(name).group === group);
  const failed = cells.filter(([, state]) => isFailure(state)).length;
  let where: string;
  if (cells.length >= MATRIX && failed > 1) where = `${group}, ${failed} of ${cells.length} failed`;
  else {
    where = failure.step ? `${failure.job.name}, ${failure.step.id}` : failure.job.name;
    if (failure.failed_jobs > 1) where = `${failure.failed_jobs} jobs failed, first ${where}`;
  }
  return said ? `${where}: ${said}` : where;
}

export interface FailedJob {
  id: JobId;
  name: string;
  attempt: string | null;
  logSeq: number | null;
  logLine: number | null;
}

/** Jobs that failed for one reason: the same step, message and place. */
export interface FailureGroup {
  key: string;
  jobs: FailedJob[];
  state: string;
  failure_class: string | null;
  /** Null while it is still being read, and when nothing is known about it. */
  reason: FailureReason | null;
  pending: boolean;
}

/** What comes first of the failures: those of the change, then those of the machine, then those that are allowed. */
const weight = ({ state }: FailureGroup) => ["infra", "allowed"].indexOf(lookOf(state));

/** The failures of a run, each reason once, in the order of the pipeline. */
export function failureGroups(jobs: Job[]): FailureGroup[] {
  const groups = new Map<string, FailureGroup>();
  for (const { id, name, attempt, state, failure_class, failure, failure_pending } of jobs) {
    if (!hasError(state)) continue;
    const key = failure ? `${state} ${failure.group}` : failure_pending ? "pending" : `${state} ${failure_class}`;
    let group = groups.get(key);
    if (!group) groups.set(key, (group = { key, jobs: [], state, failure_class, reason: failure, pending: failure_pending }));
    group.jobs.push({ id, name, attempt, logSeq: failure?.log_seq ?? null, logLine: failure?.log_line ?? null });
  }
  return [...groups.values()].sort((a, b) => weight(a) - weight(b));
}

/** Where a group failed: "test", "3 of 32 test jobs", "11 jobs". */
export function jobsOf(group: FailureGroup, jobs: Job[]): string {
  const [first] = group.jobs;
  if (group.jobs.length === 1) return first!.name;
  const { group: name } = cellOf(first!.name);
  if (!group.jobs.every((job) => cellOf(job.name).group === name)) return `${group.jobs.length} jobs`;
  return `${group.jobs.length} of ${jobs.filter((job) => cellOf(job.name).group === name).length} ${name} jobs`;
}

/** What the line of the log that states the error says. "error: " is what the page says already. */
export function errorLine({ error, given }: Pick<Opened, "error" | "given">): string | null {
  const text = error && given?.page.frames.find(({ seq }) => seq === error.seq)?.text.split("\n")[error.row];
  return (text && plain(settled(text)).trim().replace(/^error:\s*/i, "")) || null;
}
