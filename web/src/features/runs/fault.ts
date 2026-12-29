import type { EarlierAttempt, Job } from "../../api/types.ts";
import type { Fault } from "../../api/work.ts";
import { lookOf } from "../../lib/states.ts";
import { MACHINE } from "./machine.ts";
import { troubleOf } from "./trouble.ts";

/** What a fault was, in a sentence, and its own words where they say more. */
export function faultOf({ failure_class, failure }: Fault): { title: string; detail: string | null } {
  const said = failure?.message?.trim() || null;
  const trouble = troubleOf(said);
  if (trouble) return { title: `${trouble.title}.`, detail: trouble.detail };
  return { title: MACHINE[failure_class ?? ""] ?? "Nothing more is known.", detail: said };
}

/** The attempt that a fault of the machines ended and because of which the job runs again by itself, until it has ended. */
export function lostBefore(job: Job): EarlierAttempt | null {
  const [last] = job.earlier;
  return !job.terminal && !job.started_by && last && lookOf(last.state) === "infra" ? last : null;
}
