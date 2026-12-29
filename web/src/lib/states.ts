import type { Job, JobState, RunState, StepOutcome } from "@/api/types.ts";
import { words } from "./format.ts";

/** What a state looks like, everywhere: its mark, its colour and its bar. `warning` is a finding and not a state. */
export type Look = "waiting" | "queued" | "preparing" | "running" | "passed" | "failed" | "timed-out" | "infra" | "canceled" | "skipped" | "allowed" | "approval" | "warning";

/** `approval` is a blocked job that asks. */
type AnyState = RunState | JobState | StepOutcome | "approval";

const STATES: Record<AnyState, [look: Look, label?: string]> = {
  passed: ["passed"],
  failed: ["failed"],
  signaled: ["failed", "Killed by a signal"],
  out_of_memory: ["failed"],
  timed_out: ["timed-out"],
  allowed_failure: ["allowed", "Failed, allowed"],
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
  approval: ["approval", "Waits for approval"],
  canceled: ["canceled"],
  skipped: ["skipped"],
  not_run: ["skipped"],
};

/** A state this version does not know is shown by its own name rather than as something it is not. */
export const lookOf = (state: string): Look => STATES[state as AnyState]?.[0] ?? "queued";

/** `how` it ended says more of a failure that is allowed: "Out of memory, allowed". */
export function stateLabel(state: string, how?: string): string {
  if (how && lookOf(state) === "allowed") return `${stateLabel(how)}, allowed`;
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
  allowed: "text-warn",
  approval: "text-warn",
  warning: "text-warn",
};

/** The state as it is shown: a blocked job that asks waits for a person and not for other jobs. */
export const shownState = ({ state, approval }: Pick<Job, "state" | "approval">) => (approval?.state === "waiting" ? "approval" : state);
/** The branch that `state` of a repository is of: the default one, or while nobody knows that, the one that `instead` tells of. */
export const judgedBranch = ({ branch, instead }: { branch: string | null; instead: { branch: string } | null }) => branch ?? instead?.branch ?? null;
/** Of a repository without a known default branch: which branch fails, or that one of them passed, which says nothing of the repository. */
export const insteadWords = ({ branch, state }: { branch: string; state: string }, by: By | null) => `${by?.trigger === "schedule" ? "the scheduled run " : isFailure(state) ? "" : "newest run "}${stateLabel(state).toLowerCase()} on ${branch}${byHand(by)}`;

type By = { trigger: string };
const byHand = (by: By | null) => (by?.trigger === "manual" ? ", started by hand" : "");
/** How a default branch stands, where it is not a push that says so: ": the scheduled run failed". */
export const standsWords = (state: string, by: By | null) => (by?.trigger === "schedule" ? `: the scheduled run ${stateLabel(state).toLowerCase()}` : byHand(by));

export const isFailure = (state: string) => ["failed", "timed-out", "infra"].includes(lookOf(state));
/** Something in it failed, also when the pipeline allows that: there is an error to show. */
export const hasError = (state: string) => isFailure(state) || lookOf(state) === "allowed";
export const isLive = (state: string) => ["preparing", "running"].includes(lookOf(state));
/** It goes on without anybody doing something. */
export const isMoving = (state: string) => ["queued", "preparing", "running"].includes(lookOf(state));
/** The jobs of a run that wait for a person, where nothing else of it goes on. */
export const askingOf = <J extends Pick<Job, "state" | "approval">>(jobs: J[]) => (jobs.some(({ state }) => isMoving(state)) ? [] : jobs.filter(({ approval }) => approval?.state === "waiting"));
/** Nothing will happen to it any more. */
export const isOver = (state: string) => ["passed", "allowed_failure", "failed", "timed_out", "infra_failed", "canceled", "skipped"].includes(state);
