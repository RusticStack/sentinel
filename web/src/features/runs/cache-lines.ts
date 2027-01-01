import type { AttemptCaches } from "@/api/types.ts";

/** One cache over all jobs that used it. */
export interface CacheLine {
  name: string;
  jobs: number;
  missed: number;
  /** What a job that found it got; null when no job said. */
  bytes: number | null;
  /** Why it was not found, in the API's word. */
  why: string | null;
  /** Why a job could not store it, in the API's word. */
  unstored: string | null;
}

/** What `publish` says of a cache that was to be stored and was not. */
const UNSTORED: Record<string, string> = {
  too_slow: "too large for the time there is",
  too_large: "larger than the worker takes",
  too_many_files: "too many files",
  no_space: "the worker's disk is full",
  incomplete: "it holds something that cannot be kept",
  unreadable: "the microVM could not read all of it",
  not_copied: "the worker could not make one of its files",
  vm_lost: "the microVM stopped answering while it was copied",
  cache_changed: "a cache the job was given changed on the worker",
  behind_another: "another cache of the job, copied before it, failed",
  failed: "the worker's log says why",
};

export const unstoredText = (code: string) => UNSTORED[code] ?? "";

const rank = ({ missed, unstored }: CacheLine) => (missed ? 2 : unstored ? 1 : 0);

/** The caches of a run by name, the ones that were missed first. */
export function cacheLines(attempts: AttemptCaches[]): CacheLine[] {
  const lines = new Map<string, CacheLine>();
  for (const attempt of attempts) {
    if (!attempt.present) continue;
    for (const { name, outcome, bytes, publish } of attempt.caches) {
      const line = lines.get(name) ?? { name, jobs: 0, missed: 0, bytes: null, why: null, unstored: null };
      lines.set(name, line);
      line.jobs++;
      if (publish && publish in UNSTORED) line.unstored ??= publish;
      if (outcome === "hit") line.bytes = Math.max(line.bytes ?? 0, bytes ?? 0) || null;
      else {
        line.missed++;
        line.why = outcome;
      }
    }
  }
  return [...lines.values()].sort((a, b) => rank(b) - rank(a));
}
