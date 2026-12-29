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
  /** A job could not store it in the time there is for its size. */
  tooSlow: boolean;
}

const rank = ({ missed, tooSlow }: CacheLine) => (missed ? 2 : tooSlow ? 1 : 0);

/** The caches of a run by name, the ones that were missed first. */
export function cacheLines(attempts: AttemptCaches[]): CacheLine[] {
  const lines = new Map<string, CacheLine>();
  for (const attempt of attempts) {
    if (!attempt.present) continue;
    for (const { name, outcome, bytes, publish } of attempt.caches) {
      const line = lines.get(name) ?? { name, jobs: 0, missed: 0, bytes: null, why: null, tooSlow: false };
      lines.set(name, line);
      line.jobs++;
      if (publish === "too_slow") line.tooSlow = true;
      if (outcome === "hit") line.bytes = Math.max(line.bytes ?? 0, bytes ?? 0) || null;
      else {
        line.missed++;
        line.why = outcome;
      }
    }
  }
  return [...lines.values()].sort((a, b) => rank(b) - rank(a));
}
