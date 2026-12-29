"use client";
import { createContext, type ReactNode, use, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { get } from "@/api/browser";
import { listen, useChanges } from "./changes";
import { type Chosen, newerOf, type ShellParts, shellPath, type Standing, standingOf, TOPICS } from "./standing";

/** Says which organization a page is about while it is open. */
const About = createContext<(tenant: string) => () => void>(() => () => {});

const Now = createContext<{ first: Promise<ShellParts>; newer: ShellParts | null } | null>(null);

/** Follows the changes, and keeps what the sidebar says current by it. */
export function LiveStanding({ reader, first, chosen, at, position, children }: { /** The account's ID. */ reader: string; first: Promise<ShellParts>; chosen: Chosen; /** When the server read it. */ at: number; /** Where in the changes. */ position: string | null; children: ReactNode }) {
  const [newer, setNewer] = useState<{ of: Promise<ShellParts>; parts: ShellParts } | null>(null);
  const { one } = chosen;
  const from = useRef(position);
  from.current = position;
  // Parts of the page that are about an organization which is not the chosen one.
  const [others, setOthers] = useState(0);
  const about = useCallback(
    (tenant: string) => {
      if (!one || tenant === one) return () => {};
      setOthers((n) => n + 1);
      return () => setOthers((n) => n - 1);
    },
    [one],
  );
  const tenant = others ? null : one;
  // Another organization is another stream; another page of it is not. The controller tells a stream of all of them only what this reader may see.
  useEffect(() => listen(reader, tenant, from.current), [reader, tenant]);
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
  return (
    <About value={about}>
      <Now value={value}>{children}</Now>
    </About>
  );
}

/** For what is about `tenant` whatever organization is chosen: its changes are heard too. */
export function useFollows(tenant: string) {
  const about = use(About);
  useEffect(() => about(tenant), [about, tenant]);
}

export function Follows({ tenant }: { tenant: string }) {
  useFollows(tenant);
  return null;
}

/** Waits for the first answer: stands in a `Suspense`. */
export function useStanding(): Standing {
  const { first, newer } = use(Now)!;
  const known = use(first);
  return useMemo(() => standingOf(newer ? newerOf(known, newer) : known), [known, newer]);
}
