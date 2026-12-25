"use client";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { githubReturn } from "@/lib/github-app";
import { PhaseTitle } from "@/ui/phase-title";

export interface Outcome {
  title: string;
  body: ReactNode;
}

/**
 * A page GitHub sends the browser back to. What it brought is good for one use, so it is taken out of the address bar
 * at once and handled exactly once.
 */
export function Arrival({ working, handle }: { working: string; handle: (query: Record<string, string>) => Promise<Outcome> }) {
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const handled = useRef(false);
  useEffect(() => {
    if (handled.current) return;
    handled.current = true;
    const query = githubReturn(location.pathname, new URLSearchParams(location.search));
    history.replaceState(null, "", location.pathname);
    void handle(query).then(setOutcome);
  }, [handle]);
  return (
    <>
      <PhaseTitle className="">{outcome?.title ?? working}</PhaseTitle>
      <div className="mt-3 space-y-5">
        {outcome?.body ?? (
          <p role="status" className="text-quiet">
            This takes a few seconds.
          </p>
        )}
      </div>
    </>
  );
}
