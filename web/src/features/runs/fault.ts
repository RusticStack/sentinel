import type { Fault } from "../../api/work.ts";
import { troubleOf } from "./trouble.ts";

/** What went wrong with a machine, by `failure_class`. */
export const MACHINE: Record<string, string> = {
  worker_lost: "The worker was lost while the job ran.",
  lease_expired: "The worker stopped answering while the job ran.",
  reconciled: "The worker came back without the job.",
  preparation: "The job could not be set up: its checkout, image or container.",
  runtime: "The container or virtual machine failed.",
  publication: "What the job made could not be stored.",
  queue_timeout: "No worker took the job in time.",
};

/** What a fault was, in a sentence, and its own words where they say more. */
export function faultOf({ failure_class, failure }: Fault): { title: string; detail: string | null } {
  const said = failure?.message?.trim() || null;
  const trouble = troubleOf(said);
  if (trouble) return { title: `${trouble.title}.`, detail: trouble.detail };
  return { title: MACHINE[failure_class ?? ""] ?? "Nothing more is known.", detail: said };
}
