"use client";
import { useLinkStatus } from "next/link";

/** Marks the link that is being followed until its page is there. */
export function Opening() {
  const { pending } = useLinkStatus();
  return pending ? <span className="ml-2 font-normal text-quiet">opening…</span> : null;
}
