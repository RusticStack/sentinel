import type { JobState, RunState, StepOutcome } from "@/api/types.ts";
import { words } from "./format.ts";

/** How a state reads at a glance. `warn` is for what is not the fault of the code under test. */
export type Tone = "pass" | "fail" | "busy" | "warn" | "idle";
export type Shape = "check" | "cross" | "clock" | "triangle" | "running" | "waiting" | "slash" | "skip";

type AnyState = RunState | JobState | StepOutcome;

const LOOK: Record<AnyState, { tone: Tone; shape: Shape; label?: string }> = {
  passed: { tone: "pass", shape: "check" },
  failed: { tone: "fail", shape: "cross" },
  signaled: { tone: "fail", shape: "cross", label: "Killed by a signal" },
  out_of_memory: { tone: "fail", shape: "cross" },
  timed_out: { tone: "fail", shape: "clock" },
  infra_failed: { tone: "warn", shape: "triangle", label: "Infrastructure failed" },
  runtime: { tone: "warn", shape: "triangle", label: "Runtime failed" },
  active: { tone: "busy", shape: "running", label: "Running" },
  running: { tone: "busy", shape: "running" },
  preparing: { tone: "busy", shape: "running" },
  finalizing: { tone: "busy", shape: "running" },
  leased: { tone: "busy", shape: "running", label: "Starting" },
  offered: { tone: "idle", shape: "waiting", label: "Queued" },
  queued: { tone: "idle", shape: "waiting" },
  pending: { tone: "idle", shape: "waiting", label: "Waiting" },
  blocked: { tone: "idle", shape: "waiting", label: "Waiting for other jobs" },
  canceled: { tone: "idle", shape: "slash" },
  skipped: { tone: "idle", shape: "skip" },
  not_run: { tone: "idle", shape: "skip" },
};

/** A state this version does not know is shown by its own name rather than as something it is not. */
const look = (state: string) => LOOK[state as AnyState] ?? { tone: "idle" as const, shape: "waiting" as const };

export const toneOf = (state: string): Tone => look(state).tone;
export const shapeOf = (state: string): Shape => look(state).shape;

export function stateLabel(state: string): string {
  const label = look(state).label ?? words(state);
  return label.charAt(0).toUpperCase() + label.slice(1);
}
