"use client";
import { useEffect, useState } from "react";
import type { Work } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import type { Pipeline } from "@/api/types";
import type { WaitReason, Worker } from "@/api/work";
import { Problem } from "@/components/page/load";
import { StateGlyph, StateWord } from "@/components/state";
import { CoreTicks } from "@/components/time/core-ticks";
import { Ago, Elapsed } from "@/components/time/elapsed";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { branchOf, titleOf } from "@/features/runs/names";
import { merge } from "@/features/workers/machines";
import { cores } from "@/lib/amounts";
import { bytes, count } from "@/lib/format";
import { workerHref, workersHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { fitsOf, kindOf, type Size } from "./fits";
import type { Waiting } from "./waiting";

const MOST_JOBS = 12;
const MOST_WORKERS = 10;
const ABOUT_WORKERS = ["no_worker", "arch_mismatch", "label_missing", "runtime_missing", "no_matching_worker", "disk_short", "worker_offline", "capacity", "free_worker", "own_jobs", "drain", "held_off", "fairness_hold", "locality_wait", "ready"];

const sizeOf = ({ cpu_millis, memory_bytes }: Size) => `${cores(cpu_millis)}, ${bytes(memory_bytes)}`;

const needsOf = (parts: string[]) => (parts.length > 1 ? `${parts.slice(0, -1).join(", ")}, and ${parts.at(-1)}` : parts[0]);

/** Compiled once for a commit, so it is read once. */
function usePipeline(run: string, given: Loaded<Pipeline> | null) {
  const [pipeline, setPipeline] = useState(given);
  const [tries, setTries] = useState(0);
  const known = pipeline !== null;
  useEffect(() => {
    if (known) return;
    const over = new AbortController();
    get<Pipeline>(`/api/v1/runs/${encodeURIComponent(run)}/pipeline`, over.signal).then(setPipeline, () => {});
    return () => over.abort();
  }, [run, known, tries]);
  return { pipeline, again: () => (setPipeline(null), setTries(tries + 1)) };
}

/** Why each job of a run waits, and which worker would do. */
export function WaitPanel({ of: { run, known, jobs, age_ms, stuck }, at, workers, pipeline: given }: { of: Waiting; at: number; workers: NonNullable<Work["workers"]>; pipeline: Loaded<Pipeline> | null }) {
  const { pipeline, again } = usePipeline(run, given);
  const needs = new Map(pipeline?.ok ? pipeline.value.jobs.map((job) => [job.name, { cpu_millis: job.cpu_millis, memory_bytes: job.memory_bytes, disk_bytes: typeof job.disk_bytes === "number" ? job.disk_bytes : undefined }]) : []);
  const shown = jobs.length > MOST_JOBS ? jobs.slice(0, MOST_JOBS - 1) : jobs;
  const about = jobs.find(({ reason }) => ABOUT_WORKERS.includes(reason.code));
  const branch = known && branchOf(known);
  return (
    <aside aria-label="Selected run" className="sticky top-(--sticky-top) flex h-[calc(100svh-4rem)] flex-col overflow-y-auto overscroll-contain max-xl:hidden">
      <header className="border-b px-(--gutter) pt-3.5 pb-4">
        <p className="flex h-5 items-center gap-2 text-xs">
          <StateGlyph state={stuck ? "warning" : "queued"} />
          <StateWord state={stuck ? "warning" : "queued"}>{stuck ? "Needs somebody" : "Waits"}</StateWord>
          <span className="ml-auto text-muted-foreground">
            for <Elapsed since={at - age_ms} words />
          </span>
        </p>
        <h2 className="mt-1.5 line-clamp-3 text-base text-pretty break-words">
          <Link href={runHref(run)} className="hover:underline">
            {known ? titleOf(known) : jobs[0]!.name}
          </Link>
        </h2>
        {known ? (
          <>
            <p className="mt-1 text-xs break-words text-muted-foreground">
              {known.repository.tenant}/{known.repository.name}
              {known.pr === null ? null : ` #${known.pr}`}
              {known.author ? `, ${known.author}` : null}, <Ago ms={known.created_ms} className="whitespace-nowrap" />
            </p>
            <p className="mt-0.5 flex gap-2 font-mono text-xs text-muted-foreground">
              {branch ? (
                <span className="min-w-0 truncate" title={branch}>
                  {branch}
                </span>
              ) : null}
              <span className="shrink-0">{known.sha.slice(0, 7)}</span>
            </p>
          </>
        ) : null}
        <Link href={runHref(run)} className={buttonVariants({ variant: "primary", size: "sm", className: "mt-3" })}>
          Open run
        </Link>
      </header>
      <section aria-label="Waiting jobs" className="border-b px-(--gutter) py-2">
        <ul>
          {shown.map(({ job, name, reason: { text }, stuck: is }) => {
            const size = needs.get(name);
            return (
              <li key={job} className="grid grid-cols-[14px_minmax(0,1fr)] gap-x-2.5 py-1.5 text-xs">
                <StateGlyph state={is ? "warning" : "queued"} size={12} className="mt-[3px]" />
                <div className="min-w-0">
                  <p className="flex justify-between gap-3">
                    <span className="min-w-0 truncate font-medium" title={name}>
                      {name}
                    </span>
                    {size ? <span className="shrink-0 text-faint">{sizeOf(size)}</span> : null}
                  </p>
                  <p className={cn("text-pretty break-words first-letter:uppercase", is ? "" : "text-muted-foreground")}>{text}</p>
                </div>
              </li>
            );
          })}
        </ul>
        {shown.length < jobs.length ? <p className="py-1.5 pl-6 text-xs text-faint">And {count(jobs.length - shown.length, "more job")}</p> : null}
      </section>
      {about ? (
        pipeline === null ? (
          <div className="flex flex-col gap-3 px-(--gutter) py-4" role="status" aria-label="Reading what the job needs">
            <Skeleton className="h-3 w-40" />
            <Skeleton className="h-3 w-full" />
            <Skeleton className="h-3 w-full" />
          </div>
        ) : pipeline.ok ? (
          <Workers of={workers} name={about.name} needs={needs.get(about.name) ?? null} reason={about.reason} />
        ) : (
          <div className="px-(--gutter) py-4">
            <Problem fault={pipeline.error} what={`what ${about.name} needs`} inside onRetry={again} />
          </div>
        )
      ) : null}
    </aside>
  );
}

function Workers({ of, name, needs, reason }: { of: NonNullable<Work["workers"]>; name: string; needs: Size | null; reason: WaitReason }) {
  const broken = of.find((answer) => !answer.ok);
  if (broken && !broken.ok) {
    return (
      <div className="px-(--gutter) py-4">
        <Problem fault={broken.error} what={`the workers of ${broken.organization}`} inside />
      </div>
    );
  }
  const machines = merge(of.flatMap((answer) => (answer.ok ? [answer.value] : [])), null, null);
  const all = machines.flatMap(({ work }) => (work ? [work] : []));
  const every = machines.some(({ poolKind }) => poolKind !== null);
  if (!needs) return null;
  const fits = fitsOf(all, needs, reason, every);
  const shown = fits.slice(0, MOST_WORKERS);
  const largest = Math.max(needs.cpu_millis, ...shown.map(({ worker }) => worker.capacity?.cpu_millis ?? 0));
  return (
    <section aria-labelledby="fits" className="py-3 text-xs">
      <h3 id="fits" className="px-(--gutter) font-medium">
        Workers for {name}
      </h3>
      <p className="px-(--gutter) pt-0.5 pb-2 text-muted-foreground">
        It needs {needsOf([sizeOf(needs), ...kindOf(reason)])}.
      </p>
      {all.length ? (
        <ul>
          {shown.map(({ worker, fit }) => (
            <li key={worker.id}>
              <Link href={workerHref(worker.id)} title={worker.name} className="grid grid-cols-[minmax(0,1fr)_7rem] items-center gap-x-3 gap-y-0.5 px-(--gutter) py-1.5 hover:bg-muted focus-visible:outline-offset-[-2px]">
                <span className="col-span-2 truncate">{worker.name}</span>
                {fit.is === "other" ? (
                  <span className="col-span-2 break-words text-warn">{fit.text}</span>
                ) : (
                  <>
                    <span className={cn("min-w-0 truncate", fit.is === "fits" ? "text-pass" : fit.is === "small" ? "text-warn" : "text-faint")} title={fit.text}>
                      {fit.text}
                    </span>
                    <Room worker={worker} largest={largest} needs={needs} />
                  </>
                )}
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="px-(--gutter)">No worker is connected.</p>
      )}
      {fits.length > shown.length ? (
        <p className="px-(--gutter) pt-1.5 text-faint">
          <Link href={workersHref()} className="hover:text-foreground hover:underline">
            {count(fits.length - shown.length, "more worker")}
          </Link>
        </p>
      ) : null}
    </section>
  );
}

/** Its cores, and where the need of the job ends on the same scale. */
function Room({ worker, largest, needs }: { worker: Worker; largest: number; needs: Size }) {
  const whole = worker.capacity?.cpu_millis;
  return (
    <span className="relative block h-2.5" aria-hidden="true">
      {whole ? (
        <span className="block" style={{ width: `${Math.max(4, (whole / largest) * 100)}%` }}>
          <CoreTicks cores={whole / 1000} busy={worker.held.cpu_millis / 1000} state={!worker.connected ? "offline" : worker.draining ? "draining" : "online"} solid={largest > 32_000} />
        </span>
      ) : null}
      <span className="absolute -inset-y-0.5 w-px bg-foreground" style={{ left: `calc(${(needs.cpu_millis / largest) * 100}% - 1px)` }} />
    </span>
  );
}
