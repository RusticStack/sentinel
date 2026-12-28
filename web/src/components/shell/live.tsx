"use client";
import { createContext, type ReactNode, use, useEffect, useMemo, useRef, useState } from "react";
import { get } from "@/api/browser";
import { listen, useChanges } from "./changes";
import { type Chosen, newerOf, type ShellParts, shellPath, type Standing, standingOf, TOPICS } from "./standing";

const Now = createContext<{ first: Promise<ShellParts>; newer: ShellParts | null } | null>(null);

/** Follows the changes, and keeps what the sidebar says current by it. */
export function LiveStanding({ reader, first, chosen, at, position, children }: { /** The account's ID. */ reader: string; first: Promise<ShellParts>; chosen: Chosen; /** When the server read it. */ at: number; /** Where in the changes. */ position: string | null; children: ReactNode }) {
  const [newer, setNewer] = useState<{ of: Promise<ShellParts>; parts: ShellParts } | null>(null);
  const { one } = chosen;
  const from = useRef(position);
  from.current = position;
  // Another organization is another stream; another page is not.
  useEffect(() => listen(reader, one, from.current), [reader, one]);
  useChanges(TOPICS, at, async (of) => {
    const answer = await get<ShellParts>(shellPath(of, chosen));
    if (!answer.ok) return answer.error;
    setNewer((was) => ({ of: first, parts: newerOf(was?.of === first ? was.parts : {}, answer.value) }));
    return Object.values(answer.value).find((part) => !part.ok)?.error ?? null;
  });
  // What the server said last is newer than what was asked before it.
  const parts = newer?.of === first ? newer.parts : null;
  // The same object for the same words: a new one makes React draw again what the server still sends.
  const value = useMemo(() => ({ first, newer: parts }), [first, parts]);
  return <Now value={value}>{children}</Now>;
}

/** Waits for the first answer: stands in a `Suspense`. */
export function useStanding(): Standing {
  const { first, newer } = use(Now)!;
  const known = use(first);
  return useMemo(() => standingOf(newer ? newerOf(known, newer) : known), [known, newer]);
}
