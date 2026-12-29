import type { RepositoryMatches, SearchPosition } from "@/api/work.ts";
import { bytes, count } from "../../lib/format.ts";

/** The address of a search's next stretch, or of its first without a position. */
export function searchPath(repository: string, q: string, runs: string, from: SearchPosition | null): string {
  const query = new URLSearchParams({ q, runs: from ? String(from.runs) : runs });
  if (from) {
    query.set("run", from.run);
    query.set("attempt", from.attempt);
    query.set("after", String(from.after));
    if (from.carry) query.set("carry", from.carry);
  }
  return `${repository}/logs/search?${query}`;
}

/** Both stretches as one answer: what was read adds up, and the place to go on is the later one's. */
export const joined = (first: RepositoryMatches, more: RepositoryMatches): RepositoryMatches => ({
  matches: [...first.matches, ...more.matches],
  attempts_scanned: first.attempts_scanned + more.attempts_scanned,
  scanned_bytes: first.scanned_bytes + more.scanned_bytes,
  expired_attempts: first.expired_attempts + more.expired_attempts,
  missing_logs: first.missing_logs + more.missing_logs,
  runs_in_window: first.runs_in_window,
  next: more.next,
  complete: more.complete,
});

/** Where was it printed? */
export function foundSentence({ matches, complete }: RepositoryMatches): string {
  if (!matches.length) return complete ? "No line found" : "No line found yet";
  return `${count(matches.length, "line")} found in ${count(new Set(matches.map(({ run }) => run)).size, "run")}`;
}

/** What was searched and what could not be: a line that is not found may be in a log that is gone. */
export function covered(found: RepositoryMatches): string {
  const { attempts_scanned, scanned_bytes, runs_in_window, expired_attempts, missing_logs, complete } = found;
  const read = `${complete ? "Searched all" : "So far searched"} ${count(attempts_scanned - expired_attempts - missing_logs, "log")} (${bytes(scanned_bytes)}) of the newest ${count(runs_in_window, "run")}.`;
  const gone = expired_attempts + missing_logs;
  return gone ? `${read} ${count(gone, "log")} could not be searched: ${gone === 1 ? "it was" : "they were"} removed by retention or never stored.` : read;
}

/** A line around the first place it matches, for marking. */
export function around(text: string, q: string): [string, string, string] {
  const at = text.indexOf(q);
  return at < 0 ? [text, "", ""] : [text.slice(0, at), q, text.slice(at + q.length)];
}
