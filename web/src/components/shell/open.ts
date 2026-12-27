"use client";
import { useSyncExternalStore } from "react";

/** What of the shell lies over the page. One at a time, opened from anywhere. */
export type Layer = "palette" | "help" | "menu";

let shown: Layer | null = null;
const listeners = new Set<() => void>();

export function show(layer: Layer | null) {
  if (layer === shown) return;
  shown = layer;
  for (const listener of listeners) listener();
}

export const useShown = () =>
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
    () => shown,
    () => null,
  );
