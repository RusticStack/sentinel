"use client";
import { usePathname } from "next/navigation";
import { createContext, type ReactNode, use, useEffect, useRef, useState } from "react";
import { get } from "@/api/browser";
import { type Chosen, type Standing, standing } from "./standing";

const Now = createContext<{ first: Promise<Standing>; newer: Standing | null } | null>(null);

const EVERY_MS = 30_000;
/** Changing pages asks again, but not for every page of somebody who looks around. */
const FRESH_MS = 10_000;

/** Keeps what the sidebar says current while somebody can see it. */
export function LiveStanding({ first, chosen, children }: { first: Promise<Standing>; chosen: Chosen; children: ReactNode }) {
  const path = usePathname();
  const [newer, setNewer] = useState<{ of: Promise<Standing>; value: Standing } | null>(null);
  const read = useRef(0);
  const { one } = chosen;
  const slugs = chosen.slugs.join(" ");

  useEffect(() => {
    read.current = Date.now();
  }, [first]);
  useEffect(() => {
    let gone = false;
    const look = async (after: number) => {
      if (document.visibilityState !== "visible" || Date.now() - read.current < after) return;
      read.current = Date.now();
      const value = await standing(get, { one, slugs: slugs ? slugs.split(" ") : [] });
      // An answer that brought nothing leaves what is known.
      if (!gone && (value.running || value.repositories.length)) setNewer({ of: first, value });
    };
    void look(FRESH_MS);
    const timer = setInterval(() => void look(0), EVERY_MS);
    const seen = () => void look(FRESH_MS);
    document.addEventListener("visibilitychange", seen);
    return () => {
      gone = true;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", seen);
    };
  }, [path, first, one, slugs]);

  // What the server said last is newer than what was asked before it.
  return <Now value={{ first, newer: newer?.of === first ? newer.value : null }}>{children}</Now>;
}

/** Waits for the first answer: stands in a `Suspense`. */
export function useStanding(): Standing {
  const { first, newer } = use(Now)!;
  return newer ?? use(first);
}
