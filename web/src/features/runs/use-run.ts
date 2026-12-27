"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { RunDetails } from "@/api/aggregate";
import { runDetailsPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Link } from "@/api/live";
import type { Fault, Loaded } from "@/api/loaded";
import type { AttemptId, AttemptSteps, Run, RunEvent, RunSnapshot } from "@/api/types";

/** `since`: when the updates stopped, for as long as they do. */
export type RunLink = { state: Link; since: number | null } | { refused: Fault };

/** A log that is late is given up after ten seconds; this is well past it. */
const PENDING_TRIES = 30;

/**
 * A run that keeps itself current. `reopen` follows it again after a re-run: a finished run ends its stream, and the
 * new attempt would otherwise never show.
 */
export function useRun(initial: RunEvent) {
  const [snapshot, setSnapshot] = useState(initial);
  const [link, setLink] = useState<RunLink>({ state: "live", since: null });
  const [generation, setGeneration] = useState(0);
  const version = useRef(initial.version);
  const { id } = initial.run;
  const settled = initial.finished && generation === 0;

  useEffect(() => {
    if (settled) return;
    const stop = new AbortController();
    const onLink = (state: Link) =>
      setLink((before) => {
        const since = state === "live" ? null : (("since" in before && before.since) || Date.now());
        return "state" in before && before.state === state && before.since === since ? before : { state, since };
      });
    void (async () => {
      // Most runs that are looked at are over, and need none of this.
      const { Refused, runChanges } = await import("@/api/live");
      try {
        for await (const next of runChanges(id, version.current, { signal: stop.signal, onLink })) {
          onLink("live");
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

  // The end of a run may come before the reason of a failure is read out of its log; no stream says when it is.
  const unread = snapshot.finished && snapshot.run.jobs.some(({ failure_pending }) => failure_pending);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    if (!unread || tries >= PENDING_TRIES) return;
    const stop = new AbortController();
    const timer = setTimeout(() => {
      get<RunSnapshot>(`/api/v1/runs/${id}/wait`, stop.signal).then(
        (next) => {
          setTries((n) => n + 1);
          if (next.ok) setSnapshot(next.value);
        },
        () => {},
      );
    }, 1000);
    return () => {
      clearTimeout(timer);
      stop.abort();
    };
  }, [id, unread, tries]);

  const reopen = useCallback(() => setGeneration((n) => n + 1), []);
  return { snapshot, link, reopen };
}

/** The steps of attempts: the ones that came with the page, and those that are read when somebody opens a job. */
export function useSteps(details: RunDetails | null): { steps: ReadonlyMap<AttemptId, AttemptSteps>; want: (attempt: AttemptId) => void } {
  const [read, setRead] = useState<ReadonlyMap<AttemptId, AttemptSteps>>(new Map());
  const asked = useRef(new Set<AttemptId>());
  const steps = useMemo(() => {
    const given = details?.steps.flatMap(({ attempt, part }): [AttemptId, AttemptSteps][] => (part.ok ? [[attempt, part.value]] : [])) ?? [];
    return new Map([...given, ...read]);
  }, [details, read]);
  const want = useCallback((attempt: AttemptId) => {
    if (asked.current.has(attempt)) return;
    asked.current.add(attempt);
    void get<AttemptSteps>(`/api/v1/attempts/${attempt}/steps`).then((answer) => {
      // Not there yet, or not read: opening the job again asks again.
      if (!answer.ok || !answer.value.present) asked.current.delete(attempt);
      if (answer.ok) setRead((all) => new Map(all).set(attempt, answer.value));
    });
  }, []);
  return { steps, want };
}

/** Changes whenever a job settles or its log completes: that is when artifacts, caches and failures appear. */
const settledKey = (run: Run) =>
  run.jobs.map(({ attempt, terminal, log_state, failure_pending }) => (terminal ? `${attempt}:${log_state}:${failure_pending}` : "")).join();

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
