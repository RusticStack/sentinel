"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { type Opened, openingPath, type RunDetails, type RunOpening, runDetailsPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Link } from "@/api/live";
import type { Fault, Loaded } from "@/api/loaded";
import type { AttemptId, AttemptSteps, Job, Run, RunEvent, RunSnapshot } from "@/api/types";
import type { Late } from "@/server/late";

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

  // A job may end before the reason of its failure is read out of its log; no stream says when it is.
  const unread = snapshot.run.jobs.some(({ failure_pending }) => failure_pending);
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
    // What the stream has said meanwhile is newer than an answer that was asked for before it.
    // biome-ignore lint/correctness/useExhaustiveDependencies: another version ends the read
  }, [id, unread, tries, snapshot.version]);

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

/**
 * What the summary shows beside the run. It is read when the summary is first looked at, and again whenever what is
 * shown can no longer be all there is.
 */
export function useDetails(run: Run, given: Late<Loaded<RunDetails>> | null, shown: boolean): { details: Loaded<RunDetails> | null; reread: () => void } {
  const key = settledKey(run);
  const [details, setDetails] = useState(given?.now ?? null);
  const [asked, setAsked] = useState(0);
  const read = useRef(given ? `${key} 0` : null);
  useEffect(() => {
    let gone = false;
    void given?.later?.then((value) => gone || setDetails((newer) => newer ?? value));
    return () => {
      gone = true;
    };
  }, [given]);
  useEffect(() => {
    const now = `${key} ${asked}`;
    if (!shown || read.current === now) return;
    const stop = new AbortController();
    get<RunDetails>(runDetailsPath(run.id), stop.signal).then(
      (value) => {
        read.current = now;
        setDetails(value);
      },
      () => {},
    );
    return () => stop.abort();
  }, [key, asked, shown, run.id]);
  return { details, reread: useCallback(() => setAsked((n) => n + 1), []) };
}

/** Another stage of an attempt means that more is known about it: its steps, its failure, its end. */
const stageOf = (job: Job, attempt: AttemptId) => (job.attempt !== attempt ? "earlier" : job.terminal ? `${job.log_state} ${job.failure_pending}` : "");

/**
 * An attempt with the beginning of its log. What was read stays, so that going back to a job shows it at once.
 * `want` reads one before it is opened.
 */
export function useOpened(run: Run, first: Opened | null, job: Job | null, attempt: AttemptId | null) {
  const [held, setHeld] = useState<ReadonlyMap<AttemptId, { stage: string; opened: Opened }>>(() => {
    const of = first?.attempt ? run.jobs.find(({ id }) => id === first.job) : undefined;
    return new Map(of ? [[first!.attempt!, { stage: stageOf(of, first!.attempt!), opened: first! }]] : []);
  });
  const [fault, setFault] = useState<{ of: AttemptId; error: Fault } | null>(null);
  const [tries, setTries] = useState(0);
  const reading = useRef(new Set<string>());
  const want = useCallback(
    (of: Job, which: AttemptId | null) => {
      if (!which) return;
      const stage = stageOf(of, which);
      const key = `${which} ${stage}`;
      if (reading.current.has(key)) return;
      reading.current.add(key);
      get<Pick<RunOpening, "opened">>(openingPath(run.id, { view: "job", job: of.id, attempt: which }))
        .then((answer) => {
          if (!answer.ok) return setFault({ of: which, error: answer.error });
          const { opened } = answer.value;
          if (!opened) return;
          setFault(null);
          setHeld((all) => new Map(all).set(which, { stage, opened }));
        })
        .finally(() => reading.current.delete(key));
    },
    [run.id],
  );
  const now = attempt ? held.get(attempt) : undefined;
  const stale = job !== null && attempt !== null && now?.stage !== stageOf(job, attempt);
  const latest = useRef(job);
  latest.current = job;
  // biome-ignore lint/correctness/useExhaustiveDependencies: another try reads it again
  useEffect(() => {
    if (stale && latest.current) want(latest.current, attempt);
  }, [stale, attempt, want, tries, job?.log_state, job?.failure_pending]);
  return { opened: now?.opened ?? null, fault: fault && fault.of === attempt ? fault.error : null, want: (of: Job) => held.has(of.attempt ?? "") || want(of, of.attempt), retry: () => setTries((n) => n + 1) };
}
