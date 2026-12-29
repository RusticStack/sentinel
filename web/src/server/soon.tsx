import { type ReactNode, Suspense } from "react";
import { late } from "./late";

/**
 * `children`, and `fallback` in their place if they take long. Contents that are there in time go out with the page:
 * once a fallback has been painted, React shows what replaces it no sooner than 300 ms after that.
 */
export async function Soon({ fallback, children }: { fallback: ReactNode; children: Promise<Awaited<ReactNode>> }) {
  const { now, later } = await late(children);
  return later ? <Suspense fallback={fallback}>{later}</Suspense> : now;
}
