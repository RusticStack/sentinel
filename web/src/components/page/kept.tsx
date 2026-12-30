"use client";
import { Fragment, type ReactNode, Suspense, use, useState } from "react";

/**
 * The client half of `Soon`. When the page is read again and takes longer this time, what it shows stays until the new
 * contents are there: the way they came first is the way they are drawn from then on, so nothing in them starts anew.
 */
export function Kept({ fallback, later, children }: { fallback: ReactNode; later: Promise<Awaited<ReactNode>> | null; children: ReactNode }) {
  const [waited] = useState(later !== null);
  if (waited) return <Suspense fallback={fallback}>{later ?? children}</Suspense>;
  // No boundary of its own here, so the transition that brought it waits.
  // The key keeps the contents from being this component's own children. Part of them can still be on its way when React
  // compares them with the last ones, and it then compares once more: of a component's own children it removes those that
  // went a second time, which breaks the page. A fragment with a key starts that comparison anew.
  return <Fragment key="contents">{later ? use(later) : children}</Fragment>;
}
