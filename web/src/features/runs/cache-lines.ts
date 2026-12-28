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
}

/** The caches of a run by name, the ones that were missed first. */
export function cacheLines(attempts: AttemptCaches[]): CacheLine[] {
  const lines = new Map<string, CacheLine>();
  for (const attempt of attempts) {
    if (!attempt.present) continue;
    for (const { name, outcome, bytes } of attempt.caches) {
      const line = lines.get(name) ?? { name, jobs: 0, missed: 0, bytes: null, why: null };
      lines.set(name, line);
      line.jobs++;
      if (outcome === "hit") line.bytes = Math.max(line.bytes ?? 0, bytes ?? 0) || null;
      else {
        line.missed++;
        line.why = outcome;
      }
    }
  }
  return [...lines.values()].sort((a, b) => Number(b.missed > 0) - Number(a.missed > 0));
}
