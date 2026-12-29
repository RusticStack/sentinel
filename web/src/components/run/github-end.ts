import type { GithubCheck } from "../../api/types.ts";
import { words } from "../../lib/format.ts";
import { stateLabel } from "../../lib/states.ts";

/** After this long we no longer say that a check goes on. GitHub ends a job on its own machines after 6 hours. One on a machine of somebody's own may take 5 days, and until its end is heard that is not known either. */
export const MISSED_AFTER_MS = 24 * 3_600_000;

/** GitHub's conclusions as our states. One that is not here is shown by its own word, and never as passed. */
const ENDS: Record<string, [glyph: string, name?: string]> = {
  success: ["passed"],
  failure: ["failed"],
  startup_failure: ["failed", "Could not start"],
  timed_out: ["timed_out"],
  cancelled: ["canceled"],
  skipped: ["skipped"],
  neutral: ["skipped", "Neutral"],
};

export function endOf({ status, conclusion, started_ms }: GithubCheck, now: number): [glyph: string, name: string] {
  // GitHub says when a check begins and when it ends, and nothing between.
  if (status !== "completed" || conclusion === null) {
    return started_ms !== null && now - started_ms < MISSED_AFTER_MS ? ["queued", "Not finished"] : ["warning", "Not known"];
  }
  const [glyph, name] = ENDS[conclusion] ?? ["warning", stateLabel(words(conclusion))];
  return [glyph, name ?? stateLabel(glyph)];
}
