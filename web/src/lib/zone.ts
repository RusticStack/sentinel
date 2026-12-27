"use client";
import { createContext, createElement, type ReactNode, use, useEffect, useSyncExternalStore } from "react";
import { remember, ZONE_COOKIE } from "@/components/shell/cookies";

const Guess = createContext(0);
const never = () => () => {};
const own = () => new Date().getTimezoneOffset();

export function ZoneOf({ guess, children }: { guess: number; children: ReactNode }) {
  useEffect(() => {
    if (own() !== guess) remember(ZONE_COOKIE, String(own()));
  }, [guess]);
  return createElement(Guess, { value: guess }, children);
}

/** Minutes the reader is behind UTC. The server's guess while the page is taken over, so that both write the same, and then the browser's own. */
export function useZone(): number {
  const guess = use(Guess);
  return useSyncExternalStore(never, own, () => guess);
}
