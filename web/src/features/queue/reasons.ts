import type { QueuedJob, WaitReason } from "@/api/work.ts";
import { cores } from "../../lib/amounts.ts";
import { bytes, words } from "../../lib/format.ts";

export interface Reason {
  text: string;
  /** Waiting alone will not end it: somebody has to change something. */
  stuck: boolean;
}

const WAITS: Record<string, string> = {
  dependency: "waiting for other jobs of the run",
  capacity: "the workers that could run it are busy",
  drain: "the workers that could run it are draining",
  concurrency_limit: "its concurrency group is full",
  fairness_hold: "other work goes first, so that everybody gets a share",
  locality_wait: "waiting a moment for a worker that holds its caches",
  runs_again: "a fault ended its last attempt, and it runs again in a moment",
  held_off: "the workers that could run it have lost several jobs in a row and are held off",
  ready: "next to start",
};

const PAUSES: Record<string, string> = { disk_below_watermark: "the controller is short of disk space" };

export const pauseText = (code: string) => PAUSES[code] ?? words(code);

const listed = (parts: (string | false | undefined | 0)[]) => parts.filter(Boolean).join(" and ");

export function reasonOf(reason: WaitReason): Reason {
  const stuck = (text: string) => ({ text, stuck: true });
  switch (reason.code) {
    case "no_matching_worker": {
      const short = listed([reason.cpu_short && cores(reason.cpu_short), reason.memory_short && `${bytes(reason.memory_short)} of memory`]);
      return stuck(`no worker is large enough${short ? `: the closest is short of ${short}` : ""}`);
    }
    case "disk_short":
      return stuck(`no worker has enough scratch disk${reason.disk_short ? `: the closest is short of ${bytes(reason.disk_short)}` : ""}`);
    case "worker_offline":
      return stuck("the workers that could run it are offline");
    case "arch_mismatch":
      return stuck("no worker has its processor architecture");
    case "label_missing":
      return stuck("no worker has the labels it asks for");
    case "runtime_missing": {
      const os = reason.os === "windows" ? "Windows" : "Linux";
      const inside = { container: " in a container", microvm: " in a microVM", native: " without isolation" }[reason.isolation ?? ""] ?? "";
      return stuck(`no worker offers ${os}${inside}`);
    }
    case "policy":
      return stuck(`held back by policy${reason.detail ? `: ${reason.detail}` : ""}`);
    case "resource_lock":
      return { text: `waiting for ${reason.resource ?? "a resource"}, which another job is using`, stuck: false };
    case "storage":
      return { text: `nothing new starts: ${pauseText(reason.detail ?? "storage")}`, stuck: false };
    default:
      return { text: WAITS[reason.code] ?? words(reason.code), stuck: false };
  }
}

export interface WaitingRun {
  run: string;
  repo: string;
  age_ms: number;
  reasons: (Reason & { jobs: number })[];
}

/** The queue by run, oldest first, with equal reasons counted: a run of forty jobs mostly waits for itself. */
export function byRun(jobs: QueuedJob[]): WaitingRun[] {
  const runs = new Map<string, WaitingRun>();
  for (const { run, repo, age_ms, reason } of jobs) {
    let waiting = runs.get(run);
    if (!waiting) runs.set(run, (waiting = { run, repo, age_ms, reasons: [] }));
    waiting.age_ms = Math.max(waiting.age_ms, age_ms);
    const { text, stuck } = reasonOf(reason);
    const same = waiting.reasons.find((each) => each.text === text);
    if (same) same.jobs++;
    else waiting.reasons.push({ text, stuck, jobs: 1 });
  }
  // What needs somebody comes first.
  for (const { reasons } of runs.values()) reasons.sort((a, b) => Number(b.stuck) - Number(a.stuck));
  return [...runs.values()].sort((a, b) => b.age_ms - a.age_ms);
}
