import { useCallback, useEffect, useRef, useState } from "react";
import type { RunDetails } from "@/api/aggregate";
import { runDetailsPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Link } from "@/api/live";
import type { Fault, Loaded } from "@/api/loaded";
import type { Run, RunSnapshot } from "@/api/types";

export type RunLink = Link | { refused: Fault };

/**
 * A run that keeps itself current. `reopen` follows it again after a re-run: a finished run ends its stream, and the
 * new attempt would otherwise never show.
 */
export function useRun(initial: RunSnapshot) {
  const [snapshot, setSnapshot] = useState(initial);
  const [link, setLink] = useState<RunLink>("live");
  const [generation, setGeneration] = useState(0);
  const version = useRef(initial.version);
  const { id } = initial.run;
  const settled = initial.finished && generation === 0;

  useEffect(() => {
    if (settled) return;
    const stop = new AbortController();
    void (async () => {
      // Most runs that are looked at are over, and need none of this.
      const { Refused, runChanges } = await import("@/api/live");
      try {
        for await (const next of runChanges(id, version.current, { signal: stop.signal, onLink: setLink })) {
          version.current = next.version;
          setSnapshot(next);
        }
      } catch (error) {
        if (error instanceof Refused) setLink({ refused: error.fault });
        else if (!stop.signal.aborted) throw error;
      }
    })();
    return () => stop.abort();
  }, [id, generation, settled]);

  const reopen = useCallback(() => setGeneration((n) => n + 1), []);
  return { snapshot, link, reopen };
}

/** Changes whenever a job settles or its log completes: that is when artifacts, caches and failures appear. */
const settledKey = (run: Run) =>
  run.jobs.map(({ attempt, terminal, log_state }) => (terminal ? `${attempt}:${log_state}` : "")).join();

/** The run's details, read again whenever the ones shown can no longer be all there is. Null until the first re-read. */
export function useFreshDetails(run: Run): { fresh: Loaded<RunDetails> | null; reread: () => void } {
  const key = settledKey(run);
  const [fresh, setFresh] = useState<Loaded<RunDetails> | null>(null);
  const [asked, setAsked] = useState(0);
  const shown = useRef(key);
  useEffect(() => {
    if (shown.current === key && !asked) return;
    const stop = new AbortController();
    get<RunDetails>(runDetailsPath(run.id), stop.signal).then(
      (details) => {
        shown.current = key;
        setAsked(0);
        setFresh(details);
      },
      () => {},
    );
    return () => stop.abort();
  }, [key, asked, run.id]);
  return { fresh, reread: useCallback(() => setAsked((n) => n + 1), []) };
}
