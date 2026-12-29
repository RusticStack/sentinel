import { type ReactNode, Suspense } from "react";
import { late } from "./late";

export type Contents = Promise<Awaited<ReactNode>>;

/** For contents that began to be read before their place on the page: a failure is told there, or not at all without one. */
export function mind(...contents: unknown[]) {
  for (const each of contents) if (each instanceof Promise) each.catch(() => {});
}

/**
 * `children`, and `fallback` in their place if they take long. Contents that are there in time go out with the page:
 * once a fallback has been painted, React shows what replaces it no sooner than 300 ms after that.
 */
export async function Soon({ fallback, children }: { fallback: ReactNode; children: Contents }) {
  const { now, later } = await late(children);
  return later ? <Suspense fallback={fallback}>{later}</Suspense> : now;
}
