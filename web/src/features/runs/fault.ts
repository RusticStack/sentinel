import type { Fault } from "../../api/work.ts";
import { MACHINE } from "./machine.ts";
import { troubleOf } from "./trouble.ts";

/** What a fault was, in a sentence, and its own words where they say more. */
export function faultOf({ failure_class, failure }: Fault): { title: string; detail: string | null } {
  const said = failure?.message?.trim() || null;
  const trouble = troubleOf(said);
  if (trouble) return { title: `${trouble.title}.`, detail: trouble.detail };
  return { title: MACHINE[failure_class ?? ""] ?? "Nothing more is known.", detail: said };
}
