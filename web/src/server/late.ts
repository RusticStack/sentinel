import "server-only";

/** What the server had in time is in `now`; what it had not comes after the page, in `later`. */
export interface Late<T> {
  now: T | null;
  later: Promise<T> | null;
}

/**
 * How long a page waits for what stands beside its subject. These reads mostly take a few milliseconds, and a page that
 * is whole when it comes does not move. What takes longer is sent after it, into a place that is kept for it.
 */
const PATIENCE_MS = 250;

export async function late<T>(reading: Promise<T>): Promise<Late<T>> {
  let timer: ReturnType<typeof setTimeout>;
  // Not null: what was read in time can be that nothing is there.
  const over = Symbol();
  const patience = new Promise<typeof over>((resolve) => (timer = setTimeout(resolve, PATIENCE_MS, over)));
  const now = await Promise.race([reading, patience]).finally(() => clearTimeout(timer));
  return now === over ? { now: null, later: reading } : { now, later: null };
}
