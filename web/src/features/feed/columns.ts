import type { RunSummary } from "@/api/types.ts";
import { refOf } from "./describe.ts";

/**
 * One grid for the head, the rows and their skeleton. The first column takes what the longest repository and branch
 * need (`--origin`), less where the panel leaves little room. There the age is left out too: the panel has it.
 */
export const COLUMNS =
  "lg:grid-cols-[14px_min(var(--origin,8.5rem),10rem)_minmax(0,1fr)_minmax(132px,18%)_52px_48px] xl:grid-cols-[14px_min(var(--origin,8.5rem),10rem)_minmax(0,1fr)_128px_52px] min-[90rem]:grid-cols-[14px_min(var(--origin,8.5rem),11rem)_minmax(0,1fr)_140px_52px] 2xl:grid-cols-[14px_var(--origin,8.5rem)_minmax(0,1fr)_minmax(220px,24%)_52px_56px]";

/** About as wide as the text at 12 px, never less: the server cannot measure, and both have to agree. */
const textWidth = (text: string) => [...text].reduce((sum, letter) => sum + (/[iljtfrI.,:;|!'/() ]/.test(letter) ? 4.6 : /[mwMW@%]/.test(letter) ? 10.4 : /[A-Z#0-9-]/.test(letter) ? 8.4 : letter > "\u2e7f" ? 12 : 7), 0) * 1.05;

const GAP = 6;
const LEAST = 72;
const MOST = 200;

/** What the longest pair of the list needs. The branch gives way first, then the name. */
export const originWidth = (runs: RunSummary[], single: boolean) =>
  Math.ceil(Math.min(MOST, runs.reduce((most, run) => {
    const ref = refOf(run);
    return Math.max(most, (single ? 0 : textWidth(run.repository.name)) + (ref ? textWidth(ref) + (single ? 0 : GAP) : 0));
  }, LEAST)));
