import type { WaitReason } from "@/api/work.ts";
import { faultOf } from "../runs/fault.ts";
import type { Waiting } from "./waiting.ts";

export interface Reason {
  key: string;
  reason: WaitReason;
  stuck: boolean;
  names: string[];
  /** What ended their last attempt, where they run again by themselves. */
  fault: string | null;
}

/** The jobs that wait for the same, in the order of `jobs`. */
export function reasonsOf(jobs: Waiting["jobs"]): Reason[] {
  const by = new Map<string, Reason>();
  for (const { name, reason, stuck, fault: ended } of jobs) {
    const fault = ended ? faultOf(ended).title : null;
    const key = `${reason.text}\n${fault ?? ""}`;
    const same = by.get(key);
    if (same) same.names.push(name);
    else by.set(key, { key, reason, stuck, names: [name], fault });
  }
  return [...by.values()];
}
