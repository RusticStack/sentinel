"use client";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { get } from "@/api/browser";
import type { FailureReason, Job, Pipeline, Run } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { Button, buttonVariants } from "@/components/ui/button";
import { ChevronRightIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { type Excerpt, linesOf, readExcerpt, saying } from "@/features/runs/excerpt";
import { cellOf, endOf, type FailureGroup, jobsOf } from "@/features/runs/failures";
import { duration } from "@/lib/format";
import { logHref } from "@/lib/routes";
import { lookOf } from "@/lib/states";
import { cn } from "@/lib/utils";
import { CopyButton } from "./copy-button";

/** Failures that are listed before the rest is only counted. */
const LISTED = 8;
/** From here on a message is body text: at the size of a heading it would push its own lines away. */
const LONG = 160;

export interface FailurePanelProps {
  run: Run;
  group: FailureGroup;
  pipeline: Pipeline | null;
  /** Its lines: null when there are none, undefined while they are read, "own" when the panel has to read them. */
  excerpt: Excerpt | null | undefined | "own";
}

/** Why a run failed: the step, what it said, where, and the lines around it. */
export function FailurePanel({ run, group, pipeline, excerpt }: FailurePanelProps) {
  const lines = useExcerpt(group.reason, excerpt);
  return (
    <section aria-label="Why it failed" className="px-(--gutter) pb-4">
      <Detail key={group.key} run={run} group={group} pipeline={pipeline} excerpt={lines} />
    </section>
  );
}

/** All failures of a run that has several, to look at one after the other. */
export function Failures({ run, groups, chosen, pipeline, onChoose, onShowFailed }: { run: Run; groups: FailureGroup[]; chosen: FailureGroup; pipeline: Pipeline | null; onChoose: (key: string) => void; onShowFailed: () => void }) {
  const left = groups.slice(LISTED).reduce((sum, { jobs }) => sum + jobs.length, 0);
  return (
    <section aria-labelledby="failures" className="border-b pb-2">
      <h2 id="failures" className="px-(--gutter) font-medium leading-10">
        {groups.length} different failures
      </h2>
      <ul className="border-t">
        {groups.slice(0, LISTED).map((each) => (
          <li key={each.key}>
            <button
              type="button"
              aria-current={each === chosen ? "true" : undefined}
              onClick={() => onChoose(each.key)}
              className="flex min-h-8 w-full items-center gap-2.5 px-(--gutter) text-left text-xs -outline-offset-2! transition-colors hover:bg-muted aria-[current]:bg-accent aria-[current]:shadow-[inset_2px_0_0_var(--foreground)] pointer-coarse:min-h-11"
            >
              <StateGlyph state={each.state} size={12} />
              <span className="max-w-[40%] shrink-0 truncate font-medium">{jobsOf(each, run.jobs)}</span>
              <span className="min-w-0 flex-1 truncate text-muted-foreground">{each.reason?.message?.split("\n")[0] ?? ending(each, pipeline)}</span>
              {each.reason?.path ? <span className="max-w-[30%] shrink-0 truncate font-mono text-muted-foreground max-md:hidden">{fileOf(each.reason)}</span> : null}
              <ChevronRightIcon className="size-3.5 text-muted-foreground" />
            </button>
          </li>
        ))}
      </ul>
      {left ? (
        <Button variant="ghost" size="sm" className="ml-[calc(var(--gutter)-0.625rem)] text-xs" onClick={onShowFailed}>
          {left} more failed {left === 1 ? "job" : "jobs"}
        </Button>
      ) : null}
    </section>
  );
}

/** The lines of a failure that the server has not read: read when it is looked at. */
function useExcerpt(reason: FailureReason | null, given: FailurePanelProps["excerpt"]): Excerpt | null | undefined {
  const [read, setRead] = useState<{ of: string; excerpt: Excerpt | null } | null>(null);
  const attempt = given === "own" ? reason?.attempt : undefined;
  const latest = useRef(reason);
  latest.current = reason;
  useEffect(() => {
    if (!attempt || !latest.current) return;
    let gone = false;
    void readExcerpt(get, latest.current).then((excerpt) => gone || setRead({ of: attempt, excerpt }));
    return () => {
      gone = true;
    };
  }, [attempt]);
  if (given !== "own") return given;
  return reason === null ? null : read?.of === attempt ? read?.excerpt : undefined;
}

const fileOf = ({ path, line }: FailureReason) => `${path!.slice(path!.lastIndexOf("/") + 1)}${line === null ? "" : `:${line}`}`;

/** What there is to say without a message. */
function ending({ state, reason, pending }: FailureGroup, pipeline: Pipeline | null, job?: string): string {
  if (pending) return "Reading why it failed";
  const { step } = reason ?? {};
  if (lookOf(state) === "timed-out") {
    const limit = pipeline?.jobs.find(({ name }) => name === job)?.steps.find(({ id }) => id === step?.id)?.timeout_secs;
    return limit ? `Stopped after its limit of ${duration(limit * 1000).replaceAll(" ", "\u00a0")}` : "Stopped at its time limit";
  }
  if (step?.outcome === "out_of_memory") return "It used more memory than the job may have";
  if (reason) return "No test or compiler error was recognized";
  return "Nothing more is known about this failure";
}

function Detail({ run, group, pipeline, excerpt }: { run: Run; group: FailureGroup; pipeline: Pipeline | null; excerpt: Excerpt | null | undefined }) {
  const { jobs, reason, pending } = group;
  const [job] = jobs;
  const { step, message, test } = reason ?? {};
  // The heading says it of a job that was stopped.
  const how = step?.outcome === "timed_out" ? null : endOf(step ?? null);
  // Such a job did not end because of what it wrote.
  const stopped = lookOf(group.state) === "timed-out" || (step && step.outcome !== "failed");
  return (
    <>
      <p className="text-xs text-muted-foreground">
        {step ? (
          <>
            <span className="font-medium text-foreground">{step.id}</span> in{" "}
          </>
        ) : null}
        <span className={step ? "" : "font-medium text-foreground"}>{jobsOf(group, run.jobs)}</span>
        {how ? `, ${how}` : null}
      </p>
      {message ? (
        <Message text={message} />
      ) : reason && !stopped && excerpt !== null ? (
        <Found excerpt={excerpt} otherwise={ending(group, pipeline, job!.name)} />
      ) : (
        <h2 className="mt-1 text-lg">{ending(group, pipeline, job!.name)}</h2>
      )}
      {test ? <p className="mt-0.5 font-mono text-xs text-muted-foreground [font-size-adjust:ch-width_0.6] [overflow-wrap:anywhere]">{test}</p> : null}
      {jobs.length > 1 ? <Cells run={run} jobs={jobs} /> : null}
      {pending || (reason && excerpt !== null) ? <Well job={job!.name} reason={reason} excerpt={excerpt} /> : null}
      {reason?.no_network ? <p className="mt-3 max-w-[80ch] text-pretty [overflow-wrap:anywhere]">{reason.no_network}</p> : null}
      <div className="mt-3 flex flex-wrap gap-2">
        {job!.attempt ? (
          <Link href={logHref(run.id, job!.attempt, job!.logSeq === null ? undefined : { seq: job!.logSeq })} className={buttonVariants({ variant: "primary", size: "sm", className: "max-md:flex-1" })}>
            {job!.logLine === null ? "Open log" : `Open log at line ${job!.logLine.toLocaleString("en")}`}
          </Link>
        ) : null}
        {job!.attempt ? (
          <CopyButton size="sm" className="bg-foreground/8! hover:bg-foreground/14!" text={() => evidence(job!.attempt!)}>
            Copy for an agent
          </CopyButton>
        ) : null}
      </div>
    </>
  );
}

/** Where no report names the error, the line of the log that does. Its place is kept while the log is read. */
function Found({ excerpt, otherwise }: { excerpt: Excerpt | undefined; otherwise: string }) {
  const [late] = useState(excerpt === undefined);
  const said = excerpt ? saying(excerpt) : null;
  const cut = late ? "h-[2lh] line-clamp-2 md:h-[1lh] md:line-clamp-1" : "line-clamp-6";
  return (
    <>
      {excerpt ? (
        <h2 title={said ?? undefined} className={cn("mt-1 max-w-[110ch] [overflow-wrap:anywhere]", cut, !late && said && said.length > LONG ? "text-sm font-medium" : "text-lg")}>
          {said ?? otherwise}
        </h2>
      ) : (
        <div className="mt-1 flex h-13 items-center text-lg md:h-6.5">
          <Skeleton className="h-3.5 w-3/5 bg-fail-line" />
        </div>
      )}
      {late || said ? <p className="mt-0.5 min-h-4.5 text-xs text-muted-foreground">{said ? "Found in the log. No test or compiler format was recognized." : null}</p> : null}
    </>
  );
}

async function evidence(attempt: string): Promise<string> {
  const read = await get<unknown>(`/api/v1/attempts/${attempt}/evidence`);
  if (!read.ok) throw new Error(read.error.message);
  return JSON.stringify(read.value, null, 2);
}

/** Six lines of a message, and all of it on demand. */
function Message({ text }: { text: string }) {
  const [all, setAll] = useState(false);
  const [cut, setCut] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (box.current) setCut(box.current.scrollHeight > box.current.clientHeight + 1);
  }, []);
  const said = text.trim();
  const first = said.split("\n", 1)[0]!;
  const rest = said.slice(first.length + 1);
  return (
    <>
      {/* The first line says it. What follows are its circumstances, in the tool's own layout. */}
      <div ref={box} className={cn("mt-1 max-w-[110ch] [overflow-wrap:anywhere]", all ? "" : "line-clamp-6")}>
        <h2 className={cn("[text-wrap:pretty]", first.length > LONG ? "text-sm font-medium" : "text-lg")}>{first}</h2>
        {rest ? <p className="mt-0.5 font-mono text-xs leading-5 whitespace-pre-wrap text-muted-foreground [font-size-adjust:ch-width_0.6]">{rest}</p> : null}
      </div>
      {cut ? (
        <button type="button" className="mt-1 text-xs text-muted-foreground underline underline-offset-3 hover:text-foreground" onClick={() => setAll(!all)}>
          {all ? "Show less" : "Show all"}
        </button>
      ) : null}
    </>
  );
}

const CELLS = 12;

function Cells({ run, jobs }: { run: Run; jobs: FailureGroup["jobs"] }) {
  const [all, setAll] = useState(false);
  const shown = all ? jobs : jobs.slice(0, CELLS);
  return (
    <ul aria-label="Where it failed" className="mt-2 flex flex-wrap gap-1.5">
      {shown.map(({ id, name, attempt, logSeq }) => (
        <li key={id} className="max-w-full">
          <Link href={logHref(run.id, attempt!, logSeq === null ? undefined : { seq: logSeq })} title={`Log of ${name}`} className="flex h-6 items-center rounded-md bg-background px-2 text-xs text-muted-foreground transition-colors hover:text-foreground pointer-coarse:h-8">
            <span className="truncate">{cellOf(name).values ?? name}</span>
          </Link>
        </li>
      ))}
      {jobs.length > shown.length ? (
        <li>
          <Button variant="ghost" size="sm" className="h-6! text-xs" onClick={() => setAll(true)}>
            {jobs.length - shown.length} more
          </Button>
        </li>
      ) : null}
    </ul>
  );
}

/** The lines, with their place above them and the compared values below. It has its height before they are there. */
function Well({ job, reason, excerpt }: { job: string; reason: FailureReason | null; excerpt: Excerpt | null | undefined }) {
  const count = reason ? linesOf(reason) : 8;
  const { path = null, line = null, values = [], message = null } = reason ?? {};
  // Lines that wrap make a phone's well taller than anybody could tell before: what came late scrolls instead.
  const [late] = useState(excerpt === undefined);
  const folder = path?.slice(0, path.lastIndexOf("/") + 1);
  return (
    <figure className="mt-3 overflow-hidden rounded-md border border-fail-line bg-background">
      <figcaption className="flex h-9 items-center gap-3 border-b pr-1 pl-3 text-xs">
        {path ? (
          <span className="flex min-w-0 font-mono" title={`${path}${line === null ? "" : `:${line}`}`}>
            {/* Written from the right, so that it is the beginning that gives way. */}
            {folder ? (
              <span className="min-w-0 truncate text-muted-foreground [direction:rtl]">
                <bdi>{folder}</bdi>
              </span>
            ) : null}
            <span className="max-w-full shrink-0 truncate">
              {path.slice(folder!.length)}
              {line === null ? null : <span className="text-fail">:{line}</span>}
            </span>
          </span>
        ) : (
          <span className="truncate text-muted-foreground">
            Log of {job}
            {/* Here and not in the heading: it is only known with the lines, and must not wrap what stands above them. */}
            {reason?.kind === "output" && excerpt ? (excerpt.last ? ", its last lines" : ", around the last error in it") : null}
          </span>
        )}
        {path && excerpt?.of === "log" ? <span className="shrink-0 text-faint">from the log</span> : null}
        {reason ? (
          <CopyButton variant="ghost" size="sm" className="ml-auto text-xs pointer-coarse:h-8!" text={[path && `${path}${line === null ? "" : `:${line}`}`, message, ...values.map(({ label, value }) => `${label}: ${value}`), ...(path ? [] : (excerpt?.lines ?? []))].filter(Boolean).join("\n")}>
            Copy
          </CopyButton>
        ) : null}
      </figcaption>
      <div
        tabIndex={0}
        role="region"
        aria-label={excerpt?.of === "source" ? "Source around the failure" : "Output around the failure"}
        className={cn("overflow-auto py-1.5 font-mono [font-size-adjust:ch-width_0.6] text-xs leading-5 -outline-offset-2!", late ? "max-md:h-44 md:min-h-(--lines)" : "")}
        style={{ "--lines": `${count * 1.25 + 0.75}rem` } as React.CSSProperties}
      >
        {excerpt
          ? excerpt.lines.map((text, i) => {
              const number = excerpt.first + i;
              const hit = number === excerpt.marked;
              const far = reason?.kind !== "output" && excerpt.marked !== null && (number < excerpt.marked - 2 || number > excerpt.marked + 1);
              return (
                <div key={number} aria-current={hit || undefined} className={cn("flex min-w-full md:w-max", hit ? "bg-fail-tint shadow-[inset_2px_0_0_var(--fail)]" : "", far ? "max-md:hidden" : "")}>
                  <span aria-hidden="true" className={cn("w-[calc(var(--digits)*1ch+1.5rem)] shrink-0 pr-3 text-right select-none", hit ? "text-fail" : "text-faint")} style={{ "--digits": String(excerpt.first + excerpt.lines.length).length } as React.CSSProperties}>
                    {number}
                  </span>
                  <code className="min-w-0 pr-4 whitespace-pre-wrap [overflow-wrap:anywhere] [tab-size:4] md:whitespace-pre">{text || " "}</code>
                </div>
              );
            })
          : excerpt === undefined
            ? Array.from({ length: count }, (_, i) => (
                <div key={i} className="flex h-5 items-center pr-4 pl-3">
                  <Skeleton className="mr-3 ml-4 h-2 w-5" />
                  <span style={{ width: `${24 + ((i * 37) % 48)}%` }}>
                    <Skeleton className="h-2" />
                  </span>
                </div>
              ))
            : null}
      </div>
      {values.length ? <Values values={values} /> : null}
    </figure>
  );
}

const isShort = (value: string) => value.length <= 40 && !value.includes("\n");

function Values({ values }: { values: FailureReason["values"] }) {
  const row = values.every(({ value }) => isShort(value)) && values.length <= 3;
  return (
    <dl className={cn("max-h-40 overflow-auto border-t px-3 py-2 font-mono text-xs", row ? "flex flex-wrap gap-x-8 gap-y-1" : "grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1")}>
      {values.map(({ label, value }, i) => (
        <div key={i} className={row ? "flex gap-3" : "contents"}>
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="font-medium whitespace-pre-wrap [overflow-wrap:anywhere]">{value || <span className="font-sans font-normal text-faint">empty</span>}</dd>
        </div>
      ))}
    </dl>
  );
}
