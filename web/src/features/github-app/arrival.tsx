"use client";
import type { Route } from "next";
import { useRouter } from "next/navigation";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Reading } from "@/components/page/phase";
import { Wizard } from "@/components/page/wizard";
import { githubReturn } from "@/lib/github-app";
import { STEPS } from "./steps";

export interface Outcome {
  title: string;
  lead: ReactNode;
  /** The one way on. */
  next: ReactNode;
  /** The step it leads to, where it worked. */
  at?: number;
  /** Where the browser goes on by itself. `next` is the same way for whoever is faster. */
  to?: Route;
}

/**
 * A page GitHub sends the browser back to. What it brought is good for one use, so it is taken out of the address bar
 * at once and handled exactly once.
 */
export function Arrival({ working, at, handle }: { working: string; at: number; handle: (query: Record<string, string>) => Promise<Outcome> }) {
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const handled = useRef(false);
  const router = useRouter();
  useEffect(() => {
    if (handled.current) return;
    handled.current = true;
    const query = githubReturn(location.pathname, new URLSearchParams(location.search));
    history.replaceState(null, "", location.pathname);
    void handle(query).then((outcome) => {
      setOutcome(outcome);
      if (outcome.to) router.replace(outcome.to);
    });
  }, [handle, router]);
  return (
    <Wizard steps={STEPS} at={outcome?.at ?? at} title={outcome?.title ?? working} lead={outcome?.lead}>
      {outcome ? <div>{outcome.next}</div> : <Reading>This takes a few seconds.</Reading>}
    </Wizard>
  );
}
