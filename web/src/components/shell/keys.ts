"use client";
import { useEffect, useRef, useSyncExternalStore } from "react";

/**
 * Single keys. They do nothing in a field, with a modifier or under a dialog, and can be switched off, because the
 * software of some people types keys on its own. Whatever a key does is also a visible control.
 */
const OFF = "sentinel-shortcuts-off";

export interface PageKey {
  label: string;
  run: () => void;
  /** Something the page can do, and not only a way to move on it: the palette offers it. */
  action: boolean;
}

/** The keys of the page that is shown. */
const keys = new Map<string, PageKey>();
export const pageKeys: ReadonlyMap<string, PageKey> = keys;
/** Keys that meant nothing yet. React takes over the parts of a page after its frame, and one of them may be for it. */
const missed: string[] = [];
const MOST_MISSED = 20;
const never = () => () => {};

/** Takes a key for as long as the component is on the page. `label` null: a second key for something listed already. */
export function useShortcut(key: string, label: string | null, run: () => void, { on = true, action = true }: { on?: boolean; action?: boolean } = {}) {
  const latest = useRef(run);
  // Only while a page that the server drew is taken over: what was pressed on one page is not for the next.
  const takenOver = useSyncExternalStore(never, () => false, () => true);
  useEffect(() => {
    latest.current = run;
  });
  // biome-ignore lint/correctness/useExhaustiveDependencies: `takenOver` ends by itself, which is no reason to do it again
  useEffect(() => {
    if (!on) return;
    const entry: PageKey = { label: label ?? "", run: () => latest.current(), action };
    keys.set(key, entry);
    for (let at = missed.indexOf(key); takenOver && at >= 0; at = missed.indexOf(key)) {
      missed.splice(at, 1);
      entry.run();
    }
    return () => {
      if (keys.get(key) === entry) keys.delete(key);
    };
  }, [key, label, on, action]);
}

const listeners = new Set<() => void>();
let off: boolean | undefined;

function read(): boolean {
  if (off === undefined) {
    try {
      off = localStorage.getItem(OFF) === "1";
    } catch {
      off = false;
    }
  }
  return !off;
}

export const useSingleKeys = () =>
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
    read,
    () => true,
  );

export function setSingleKeys(on: boolean) {
  off = !on;
  try {
    localStorage.setItem(OFF, on ? "0" : "1");
  } catch {
    // Storage is off: the choice holds until the page is left.
  }
  for (const listener of listeners) listener();
}

const typing = (target: EventTarget | null) => target instanceof HTMLElement && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName));
const OVERLAY = 'dialog[open], [role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"]';
/** Something lies over the page and has the keyboard. */
const covered = () => [...document.querySelectorAll(OVERLAY)].some((each) => each.checkVisibility());

/** Listens while the shell is there. `go` follows G and a key and says whether there is such a place. */
export function useKeys({ go, palette, help, sidebar }: { go: (key: string) => boolean; palette: () => void; help: () => void; sidebar: () => void }) {
  const latest = useRef({ go, palette, help, sidebar });
  useEffect(() => {
    latest.current = { go, palette, help, sidebar };
  });
  useEffect(() => {
    let going = Number.NEGATIVE_INFINITY;
    const press = (event: KeyboardEvent) => {
      const { go, palette, help, sidebar } = latest.current;
      const { key } = event;
      if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && key.toLowerCase() === "k") {
        event.preventDefault();
        palette();
        return;
      }
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey || typing(event.target) || !read() || covered()) return;
      const second = event.timeStamp - going < 1500;
      going = key === "g" && !second ? event.timeStamp : Number.NEGATIVE_INFINITY;
      if (second && go(key)) event.preventDefault();
      else if (key === "?") help();
      else if (key === "[") sidebar();
      else if (keys.has(key)) keys.get(key)!.run();
      else return void (missed.length < MOST_MISSED && missed.push(key));
      event.preventDefault();
    };
    addEventListener("keydown", press);
    return () => removeEventListener("keydown", press);
  }, []);
}
