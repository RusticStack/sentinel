"use client";
import { useEffect, useState } from "react";
import { faultIn, type Work, workPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Topic } from "@/api/live";
import type { Loaded } from "@/api/loaded";
import type { Job, Pipeline } from "@/api/types";
import type { WaitReason, Worker, Workers } from "@/api/work";
import { Problem } from "@/components/page/load";
import { useChanges } from "@/components/shell/changes";
import { useFollows } from "@/components/shell/live";
import { OPENS, RowLink } from "@/components/table/opens";
import { CoreTicks } from "@/components/time/core-ticks";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { merge } from "@/features/workers/machines";
import { cores } from "@/lib/amounts";
import { bytes, count } from "@/lib/format";
import { workerHref, workersHref } from "@/lib/places";
import { cn } from "@/lib/utils";
import { fitsOf, kindOf, type Size } from "./fits";
import { ReasonText } from "./reason-text";
import { Remedy } from "./remedy";

const MOST_WORKERS = 10;
/** Where the reason is a part of a page and not the page. */
const FEW_WORKERS = 3;
const TOPICS: readonly Topic[] = ["queue", "workers"];
const PARTS: (keyof Work)[] = ["queue", "workers"];
const ABOUT_WORKERS = ["no_worker", "arch_mismatch", "label_missing", "runtime_missing", "no_matching_worker", "disk_short", "worker_offline", "capacity", "free_worker", "own_jobs", "repository_bound", "organization_bound", "drain", "held_off", "fairness_hold", "own_first", "locality_wait", "ready"];

const needsOf = (parts: string[]) => (parts.length > 1 ? `${parts.slice(0, -1).join(", ")}, and ${parts.at(-1)}` : parts[0]);

/** Why a job waits, and which worker would do. For the page of its run, and only while no worker has the job. */
export function JobWait({ job, tenant, pipeline, short }: { job: Pick<Job, "id" | "name">; /** The organization of its repository. */ tenant: string; pipeline: Pipeline | null; /** Only the workers that come nearest. */ short?: boolean }) {
  const [work, setWork] = useState<Loaded<Work> | null>(null);
  const [at] = useState(() => Date.now());
  const path = workPath(PARTS, { one: tenant, slugs: [tenant] });
  async function reread() {
    const answer = await get<Work>(path);
    setWork(answer);
    return answer.ok ? faultIn(answer.value) : answer.error;
  }
  useEffect(() => {
    const over = new AbortController();
    get<Work>(path, over.signal).then(setWork, () => {});
    return () => over.abort();
  }, [path]);
  useChanges(TOPICS, at, reread);
  useFollows(tenant);

  if (!work) {
    return (
      <div className="flex flex-col gap-3 px-(--gutter) py-4" role="status" aria-label="Reading why it waits">
        <Skeleton className="h-3 w-64" />
        <Skeleton className="h-3 w-full max-w-xl" />
      </div>
    );
  }
  const fault = work.ok ? faultIn(work.value) : work.error;
  if (!work.ok || fault) return <Problem fault={fault!} what={`why ${job.name} waits`} onRetry={reread} />;
  const reason = work.value.queue?.flatMap((answer) => (answer.ok ? answer.value.jobs : [])).find((each) => each.job === job.id)?.reason;
  // The queue lists its oldest only, and what a job waits for is known to nobody else.
  if (!reason) return null;
  const needs = pipeline?.jobs.find(({ name }) => name === job.name);
  return (
    <>
      <p className="px-(--gutter) pt-4 pb-3 text-pretty first-letter:uppercase">
        <ReasonText of={reason} />. <Remedy of={reason} className="text-muted-foreground" />
      </p>
      {needs && ABOUT_WORKERS.includes(reason.code) ? (
        <WorkersFor lists={(work.value.workers ?? []).flatMap((answer) => (answer.ok ? [answer.value] : []))} name={job.name} needs={{ cpu_millis: needs.cpu_millis, memory_bytes: needs.memory_bytes, disk_bytes: typeof needs.disk_bytes === "number" ? needs.disk_bytes : undefined }} reason={reason} most={short ? FEW_WORKERS : undefined} />
      ) : null}
    </>
  );
}

export function WorkersFor({ lists, name, needs, reason, most = MOST_WORKERS }: { lists: Workers[]; name: string; needs: Size; reason: WaitReason; most?: number }) {
  const machines = merge(lists, null, null);
  const all = machines.flatMap(({ work }) => (work ? [work] : []));
  const fits = fitsOf(all, needs, reason, machines.some(({ poolKind }) => poolKind !== null));
  const shown = fits.slice(0, most);
  const largest = Math.max(needs.cpu_millis, ...shown.map(({ worker }) => worker.capacity?.cpu_millis ?? 0));
  return (
    <section aria-label={`Workers for ${name}`} className="border-t">
      <h3 className="flex flex-wrap gap-x-2 border-b bg-well px-(--gutter) py-1.5 text-xs">
        <span className="font-medium">Workers for {name}</span>
        <span className="text-muted-foreground">It needs {needsOf([cores(needs.cpu_millis), bytes(needs.memory_bytes), ...kindOf(reason)])}.</span>
      </h3>
      {all.length ? (
        <ul>
          {shown.map(({ worker, fit }) => (
            <li key={worker.id} className={cn("grid grid-cols-[minmax(0,1fr)_7rem] items-center gap-x-4 gap-y-0.5 border-b px-(--gutter) py-2 transition-colors hover:bg-muted sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)_10rem]", OPENS)}>
              <RowLink href={workerHref(worker.id)} title={worker.name} className="truncate font-medium">
                {worker.name}
              </RowLink>
              <span className={cn("min-w-0 text-xs wrap-anywhere max-sm:order-last max-sm:col-span-2", fit.is === "fits" ? "text-pass" : fit.is === "small" || fit.is === "other" ? "text-warn" : "text-faint")}>{fit.text}</span>
              <Room worker={worker} largest={largest} needs={needs} />
            </li>
          ))}
        </ul>
      ) : (
        <p className="px-(--gutter) py-3 text-muted-foreground">No worker is connected.</p>
      )}
      {fits.length > shown.length ? (
        <p className="px-(--gutter) py-2 text-xs text-muted-foreground">
          <Link href={workersHref()} className="hover:text-foreground hover:underline">
            {count(fits.length - shown.length, "more worker")}
          </Link>
        </p>
      ) : null}
    </section>
  );
}

/** Its cores, and where the need of the job ends on the same scale. Ticks have a most width and would leave that scale. */
function Room({ worker, largest, needs }: { worker: Worker; largest: number; needs: Size }) {
  const whole = worker.capacity?.cpu_millis;
  return (
    <span className="relative block h-2.5" aria-hidden="true">
      {whole ? (
        <span className="block" style={{ width: `${Math.max(4, (whole / largest) * 100)}%` }}>
          <CoreTicks cores={whole / 1000} busy={worker.held.cpu_millis / 1000} state={!worker.connected ? "offline" : worker.draining ? "draining" : "online"} solid />
        </span>
      ) : null}
      <span className="absolute -inset-y-0.5 w-px bg-foreground" style={{ left: `calc(${(needs.cpu_millis / largest) * 100}% - 1px)` }} />
    </span>
  );
}
