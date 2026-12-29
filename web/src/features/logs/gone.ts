import type { LogGone } from "../../api/types.ts";

/** When and why a log was deleted, as a sentence. */
export function goneWords({ expired_ms, deleted_by }: LogGone): string {
  const day = new Date(expired_ms).toISOString().slice(0, 10);
  if (!deleted_by) return `Its storage time was over on ${day}.`;
  const { name, platform } = deleted_by;
  return `${name ?? (platform ? "An administrator of the platform" : "Somebody who has left since")} deleted it on ${day}.`;
}
