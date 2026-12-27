import type { WorkersCount } from "@/api/aggregate.ts";
import { inWords } from "../../lib/in-words.ts";
import { type Machine, standingOf } from "./machines.ts";

/** "9 of 24 cores are busy" for whoever sees every organization's jobs, "your jobs use 9 of 24 cores" for everybody else: the rest may be in use, which nobody tells them. */
export function coresOf({ busy_millis, all_millis }: WorkersCount, all: boolean): string {
  const [busy, whole] = [busy_millis, all_millis].map((millis) => Math.round(millis / 1000).toLocaleString("en"));
  return all ? `${busy} of ${whole} cores are busy` : `your jobs use ${busy} of ${whole} cores`;
}

/** The page in one sentence: what is missing, how much is in use, and what finds no place. `stuck`: jobs that no worker can run. */
export function sentenceOf(count: WorkersCount | null, machines: Machine[], stuck: number, all: boolean): string {
  if (!count) return "not every worker could be read";
  const { workers, offline, unfit } = count;
  if (workers === offline) return workers ? `${workers === 1 ? "the only worker is" : `all ${workers} workers are`} offline, so nothing can run` : "no worker is connected, so nothing can run";
  const parts = [coresOf(count, all)];
  const held = machines.filter((machine) => standingOf(machine) === "held-off").length;
  if (offline) parts.push(`${inWords(offline)} ${offline === 1 ? "worker is" : "workers are"} offline`);
  if (unfit) parts.push(`${inWords(unfit)} cannot run jobs`);
  if (held) parts.push(`${inWords(held)} ${held === 1 ? "is" : "are"} held off`);
  if (stuck) parts.push(`${inWords(stuck)} ${stuck === 1 ? "job has" : "jobs have"} nowhere to run`);
  return parts.length > 2 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : parts.join(", ");
}
