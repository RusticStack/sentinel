"use client";
import type { Work } from "@/api/aggregate";
import { Problem } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { CoreTicks } from "@/components/time/core-ticks";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { loadOf, standingOf } from "@/features/workers/machines";
import { count } from "@/lib/format";
import { capital } from "@/lib/in-words";
import { queueHref, workerHref, workersHref } from "@/lib/places";
import { machinesOf, queueOf } from "./needs";

const MOST = 6;
/** With more cores than this on the scale a tick has no room of its own. */
const TICKS = 40;
/** The one to look at first: nobody can use it, soon nobody can, nothing of it is free. */
const RANK = { offline: 0, unfit: 1, removing: 2, draining: 3, ready: 4 };
const WORDS = { offline: "Offline", unfit: "Not usable", removing: "Removing", draining: "Draining", ready: "Idle" };

/** Whether there are machines enough. */
export function Crew({ work, workers }: { work: Work; workers: NonNullable<Work["workers"]> }) {
  const machines = machinesOf(work)
    .map((machine) => {
      const [busy, all] = loadOf(machine).cpu ?? [0, 0];
      return { machine, standing: standingOf(machine), busy: busy / 1000, cores: all / 1000 };
    })
    .sort((a, b) => RANK[a.standing] - RANK[b.standing] || b.busy / (b.cores || 1) - a.busy / (a.cores || 1) || b.cores - a.cores);
  const shown = machines.slice(0, MOST);
  const rest = machines.slice(MOST);
  const up = machines.filter(({ machine }) => machine.connected);
  const sum = (list: typeof machines, of: "busy" | "cores") => Math.round(list.reduce((total, each) => total + each[of], 0));
  const largest = Math.max(1, ...shown.map(({ cores }) => cores));
  const crowded = queueOf(work).filter(({ reason }) => ["capacity", "free_worker", "own_jobs"].includes(reason.code)).length;
  const inUse = (list: typeof machines) => {
    const of = `${sum(list, "busy").toLocaleString("en")} of ${sum(list, "cores").toLocaleString("en")} cores`;
    return work.hosts ? `${of} busy` : `your jobs use ${of}`;
  };
  const broken = workers.find((answer) => !answer.ok);
  return (
    <Section title="Workers" aside={up.length ? capital(inUse(up)) : null}>
      {broken && !broken.ok ? <Problem fault={broken.error} what={`the workers of ${broken.organization}`} /> : null}
      {crowded && !broken ? (
        <p className="px-(--gutter) pb-2 text-xs text-muted-foreground">
          <Link href={queueHref()} className="text-foreground underline decoration-line-strong hover:decoration-current">
            {count(crowded, "job")}
          </Link>{" "}
          {crowded === 1 ? "waits" : "wait"} for a free worker.
        </p>
      ) : null}
      {shown.length ? (
        <ul className="pb-2">
          {shown.map(({ machine, standing, busy, cores }) => (
            <li key={machine.id}>
              <Link href={workerHref(machine.id)} title={machine.name} className="grid grid-cols-[minmax(0,1fr)_4.5rem] items-center gap-x-3 px-(--gutter) py-2 text-xs hover:bg-muted focus-visible:outline-offset-[-2px]">
                <span className="col-span-2 truncate font-medium">{machine.name}</span>
                <span style={{ width: `${Math.max(6, (cores / largest) * 100)}%` }}>
                  <CoreTicks cores={cores} busy={busy} state={standing === "offline" || standing === "unfit" ? "offline" : standing === "ready" ? "online" : "draining"} solid={largest > TICKS} />
                </span>
                <span className={standing === "offline" || standing === "unfit" ? "text-right text-warn" : "text-right text-faint"}>{standing === "ready" && busy ? `${Math.round(busy)} of ${Math.round(cores)}` : WORDS[standing]}</span>
              </Link>
            </li>
          ))}
        </ul>
      ) : broken ? null : (
        <div className="px-(--gutter) pb-4 text-xs text-muted-foreground">
          <p>No worker is connected, so nothing can run.</p>
          <Link href="/workers/add" className={buttonVariants({ size: "sm", className: "mt-3" })}>
            Add a worker
          </Link>
        </div>
      )}
      {rest.length ? (
        <p className="px-(--gutter) pb-4 text-xs text-faint">
          <Link href={workersHref()} className="hover:text-foreground hover:underline">
            {count(rest.length, "more worker")}
          </Link>
          , {inUse(rest)}
        </p>
      ) : null}
    </Section>
  );
}
