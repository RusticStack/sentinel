import type { JobState, RunState, StepOutcome } from "@/api/types";
import { words } from "@/lib/format";

/** How a state reads at a glance. `warn` is for what is not the fault of the code under test. */
export type Tone = "pass" | "fail" | "busy" | "warn" | "idle";
type Shape = "check" | "cross" | "clock" | "triangle" | "running" | "waiting" | "slash" | "skip";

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

export function stateLabel(state: string): string {
  const label = look(state).label ?? words(state);
  return label.charAt(0).toUpperCase() + label.slice(1);
}

export const TONE_TEXT: Record<Tone, string> = {
  pass: "text-pass",
  fail: "text-fail",
  busy: "text-busy",
  warn: "text-warn",
  idle: "text-idle",
};

/* Solid shapes are settled, open ones are not, and no two states share an outline: colour is never the only cue. */
const DISC = "M8 1a7 7 0 1 0 0 14A7 7 0 0 0 8 1Z";
const RING = "M8 1a7 7 0 1 0 0 14A7 7 0 0 0 8 1Zm0 2a5 5 0 1 1 0 10A5 5 0 0 1 8 3Z";
const SHAPES: Record<Shape, string> = {
  check: `${DISC}m3.6 4.3 1.3 1.3-5.7 5.7-3.2-3.2 1.3-1.3 1.9 1.9Z`,
  cross: "M4.9 1h6.2L15 4.9v6.2L11.1 15H4.9L1 11.1V4.9Zm.9 3.4L4.4 5.8 6.6 8l-2.2 2.2 1.4 1.4L8 9.4l2.2 2.2 1.4-1.4L9.4 8l2.2-2.2-1.4-1.4L8 6.6Z",
  clock: `${DISC}m-1 3h2v3.6l2.6 1.5-1 1.7L7 8.7Z`,
  triangle: "M8 1 16 15H0Zm-1 5v4h2V6Zm0 5.2v1.9h2v-1.9Z",
  running: `${RING}m0 2a3 3 0 0 1 0 6Z`,
  waiting: RING,
  slash: `${RING}M4.2 3.2l8.6 8.6-1.4 1.4-8.6-8.6Z`,
  skip: "M1 2l6.5 6L1 14Zm7 0 6.500 6L8 14Z",
};

export function StateMark({ state, className = "size-4" }: { state: string; className?: string }) {
  const { tone, shape } = look(state);
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" fillRule="evenodd" aria-hidden="true" className={`shrink-0 ${TONE_TEXT[tone]} ${className}`}>
      <path d={SHAPES[shape]} />
    </svg>
  );
}

export function State({ state, className = "" }: { state: string; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap ${className}`}>
      <StateMark state={state} />
      {stateLabel(state)}
    </span>
  );
}
