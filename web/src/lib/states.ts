import type { JobState, RunState, StepOutcome } from "@/api/types.ts";
import { words } from "./format.ts";

/** What a state looks like, everywhere: its mark, its colour and its bar. `warning` is a finding and not a state. */
export type Look = "waiting" | "queued" | "preparing" | "running" | "passed" | "failed" | "timed-out" | "infra" | "canceled" | "skipped" | "warning";

type AnyState = RunState | JobState | StepOutcome;

const STATES: Record<AnyState, [look: Look, label?: string]> = {
  passed: ["passed"],
  failed: ["failed"],
  signaled: ["failed", "Killed by a signal"],
  out_of_memory: ["failed"],
  timed_out: ["timed-out"],
  infra_failed: ["infra", "Infrastructure failed"],
  runtime: ["infra", "Infrastructure failed"],
  active: ["running", "Running"],
  running: ["running"],
  finalizing: ["running", "Running"],
  preparing: ["preparing"],
  leased: ["preparing", "Preparing"],
  offered: ["queued", "Queued"],
  queued: ["queued"],
  pending: ["queued", "Queued"],
  blocked: ["waiting", "Waits for other jobs"],
  canceled: ["canceled"],
  skipped: ["skipped"],
  not_run: ["skipped"],
};

/** A state this version does not know is shown by its own name rather than as something it is not. */
export const lookOf = (state: string): Look => STATES[state as AnyState]?.[0] ?? "queued";

export function stateLabel(state: string): string {
  const label = STATES[state as AnyState]?.[1] ?? words(state);
  return label.charAt(0).toUpperCase() + label.slice(1);
}

/** Text in the colour of a state. */
export const TONE: Record<Look, string> = {
  waiting: "text-faint",
  queued: "text-muted-foreground",
  preparing: "text-live",
  running: "text-live",
  passed: "text-pass",
  failed: "text-fail",
  "timed-out": "text-fail",
  infra: "text-warn",
  canceled: "text-muted-foreground",
  skipped: "text-faint",
  warning: "text-warn",
};

export const isFailure = (state: string) => ["failed", "timed-out", "infra"].includes(lookOf(state));
export const isLive = (state: string) => ["preparing", "running"].includes(lookOf(state));
/** Nothing will happen to it any more. */
export const isOver = (state: string) => ["passed", "failed", "timed_out", "infra_failed", "canceled", "skipped"].includes(state);

/** For the pages that are not rebuilt yet; goes with `src/ui/state.tsx`. */
export type Tone = "pass" | "fail" | "busy" | "warn" | "idle";
export type Shape = "check" | "cross" | "clock" | "triangle" | "running" | "waiting" | "slash" | "skip";
const OLD: Record<Look, [Tone, Shape]> = {
  waiting: ["idle", "waiting"],
  queued: ["idle", "waiting"],
  preparing: ["busy", "running"],
  running: ["busy", "running"],
  passed: ["pass", "check"],
  failed: ["fail", "cross"],
  "timed-out": ["fail", "clock"],
  infra: ["warn", "triangle"],
  canceled: ["idle", "slash"],
  skipped: ["idle", "skip"],
  warning: ["warn", "triangle"],
};
export const toneOf = (state: string): Tone => OLD[lookOf(state)][0];
export const shapeOf = (state: string): Shape => OLD[lookOf(state)][1];
