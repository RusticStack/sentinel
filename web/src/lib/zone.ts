"use client";
import { createContext, use, useSyncExternalStore } from "react";

/** Minutes that the reader's clock is behind UTC, as the last page told the server. */
export const ZONE_COOKIE = "sentinel-zone";
export const zoneOf = (value: string | undefined) => (value && /^-?\d{1,3}$/.test(value) ? Number(value) : 0);
export const Zone = createContext(0);

const never = () => () => {};
/** The server's guess while the page is taken over, so that both write the same, and then the browser's own. */
export function useZone(): number {
  const guess = use(Zone);
  return useSyncExternalStore(
    never,
    () => new Date().getTimezoneOffset(),
    () => guess,
  );
}
