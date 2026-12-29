"use client";
import { lazy, type ReactNode, Suspense } from "react";
import type { Host } from "@/api/administration";
import type { WorkerJob, WorkerJobs } from "@/api/work";
import { WithRail } from "@/components/page/layouts";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Fact, Facts, Section } from "@/components/page/section";
import { BusyButton } from "@/components/form/busy-button";
import { TopBar } from "@/components/shell/top-bar";
import { StateGlyph } from "@/components/state";
import { OPENS, RowLink } from "@/components/table/opens";
import { CoreTicks } from "@/components/time/core-ticks";
import { Ago, Elapsed, NotLive } from "@/components/time/elapsed";
import { buttonVariants } from "@/components/ui/button";
import { EllipsisIcon, TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { MenuButton } from "@/components/ui/menu-button";
import { cores } from "@/lib/amounts";
import { useNow } from "@/lib/clock";
import { bytes, count, duration } from "@/lib/format";
import { workersHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { Address, Command } from "./command";
import { useWorkerActions } from "./controls";
import { troubleOf } from "./fleet";
import { CoreLanes, LaneScale } from "./lanes";
import { hasNetwork, isExposed, loadOf, type Machine, shareOf, standingOf, versionOf } from "./machines";
import { Doing, EverythingShown } from "./standing";
import { type FleetProps, useFleet } from "./use-fleet";

/** Below everything else, and for administrators: its script comes after the page's. */
const Operating = lazy(() => import("./operating"));
const ISOLATION: Record<string, string> = { container: "containers", microvm: "microVMs", native: "none, on the machine itself" };
const TRAIL = [{ label: "Workers", href: workersHref() }];
const MOST_JOBS = 50;

export function WorkerView({ id, ...props }: FleetProps & { id: string }) {
  const { fleet, ran, read, following, reread } = useFleet(props, id);
  const { busy, drain, entriesOf, dialog } = useWorkerActions(reread);
  const machine = fleet.machines.find((each) => each.id === id);
  if (!machine) {
    return (
      <>
        <TopBar trail={TRAIL} page="Worker" />
        <PageHead title="This worker is gone" facts={<>It was removed, or you may no longer see it. <Link href={workersHref()} className="underline">All workers</Link></>} />
      </>
    );
  }
  const { host, work, name } = machine;
  const standing = standingOf(machine);
  const jobs = ran.jobs[id];
  const all = (loadOf(machine).cpu?.[1] ?? 0) / 1000;
  const trouble = troubleOf(id, ran);
  const stopped = Boolean(work?.draining || work?.held_off_until_ms);
  return (
    <div className="flex flex-1 flex-col" data-stale={following.since || following.ended ? "" : undefined}>
      <TopBar trail={TRAIL} page={name}>
        {host ? (
          <>
            {work && standing !== "removing" ? (
              <BusyButton size="sm" busy={busy === id} onClick={() => drain(machine, !stopped)}>
                {stopped ? "Take jobs again" : "Drain"}
              </BusyButton>
            ) : null}
            {standing === "removing" ? null : (
              <MenuButton items={() => entriesOf(machine, fleet.upgrade, "beside")} aria-label={`Actions for ${name}`} className={buttonVariants({ variant: "ghost", size: "icon-sm" })}>
                <EllipsisIcon />
              </MenuButton>
            )}
          </>
        ) : null}
      </TopBar>
      <PageHead
        title={name}
        facts={
          following.ended ? (
            <span className="text-warn">
              Your session has ended. <a href={`/login?next=/workers/${id}`} className="underline">Sign in</a>
            </span>
          ) : following.since ? (
            <span className="text-warn"><NotLive since={following.since} busy={false} /></span>
          ) : (
            <>
              {standing !== "ready" || !work ? (
                <Doing of={machine} past={ran.past[id]} />
              ) : host ? (
                `${Math.round(work.held.cpu_millis / 100) / 10} of ${cores(work.capacity?.cpu_millis ?? 0)} busy with ${work.held_attempts ? count(work.held_attempts, "job") : "no jobs"}`
              ) : (
                `Your jobs use ${Math.round(work.held.cpu_millis / 100) / 10} of ${cores(work.capacity?.cpu_millis ?? 0)}`
              )}
              {host ? <EverythingShown /> : null}
            </>
          )
        }
      />
      {fleet.failed.map(({ what, fault }) => (
        <div key={what} className="-mb-px">
          <Problem fault={fault} what={what} onRetry={reread} />
        </div>
      ))}
      <Notes host={host} upgrade={fleet.upgrade} trouble={trouble} offline={standing === "offline"} heldOff={standing === "held-off" ? work!.held_off_until_ms! : null} />
      <WithRail rail={<Rail of={machine} />}>
        {jobs ? (
          <Section title="Last 30 minutes" aside={host && jobs.others.jobs ? `${count(jobs.others.jobs, "job")} of other organizations ${jobs.others.jobs === 1 ? "is" : "are"} not shown` : null}>
            <div className="px-(--gutter) pb-4">
              <CoreLanes ran={jobs} cores={all} at={read} tall />
              <LaneScale />
            </div>
            <Jobs ran={jobs} />
          </Section>
        ) : (
          <p className="px-(--gutter) py-4 text-muted-foreground">{work ? "What it ran of late could not be read." : "Its jobs can be seen by members of an organization that may use it."}</p>
        )}
        {host ? (
          // As high as it will be, since the rail stands under it on a phone.
          <Suspense fallback={<div className="h-[593px] max-md:h-[879px]" />}>
            <Operating of={machine} host={host} onSaved={reread} />
          </Suspense>
        ) : null}
      </WithRail>
      {dialog}
    </div>
  );
}

function Jobs({ ran }: { ran: WorkerJobs }) {
  const jobs = ran.jobs.toSorted((a, b) => (b.to_ms ?? Number.MAX_SAFE_INTEGER) - (a.to_ms ?? Number.MAX_SAFE_INTEGER) || b.from_ms - a.from_ms);
  if (!jobs.length) return <p className="border-t px-(--gutter) py-4 text-muted-foreground">It ran nothing in this time that you may see.</p>;
  return (
    <>
      <ul aria-label="Its jobs" className="border-t">
        {jobs.slice(0, MOST_JOBS).map((job) => (
          <Row key={job.attempt} of={job} />
        ))}
      </ul>
      {jobs.length > MOST_JOBS || ran.truncated ? <p className="border-t px-(--gutter) py-2 text-xs text-faint">The {MOST_JOBS} newest are listed.</p> : null}
    </>
  );
}

function Row({ of: { name, repository, run, state, cpu_millis, from_ms, to_ms } }: { of: WorkerJob }) {
  return (
    <li className={`grid grid-cols-[14px_minmax(0,1fr)_auto] items-center gap-x-3 px-(--gutter) py-2 not-first:border-t hover:bg-muted sm:grid-cols-[14px_minmax(0,1fr)_5rem_5rem_6rem] ${OPENS}`}>
      {state === null ? <span title="It has run again since" className="text-center text-faint">·</span> : <StateGlyph state={state} label />}
      <span className="min-w-0 truncate">
        <RowLink href={runHref(run)} className="font-medium">
          {name}
        </RowLink>
        <span className="text-muted-foreground"> in {repository.tenant}/{repository.name}</span>
      </span>
      <span className="text-right text-muted-foreground max-sm:hidden">{cores(cpu_millis)}</span>
      {to_ms === null ? <Elapsed since={from_ms} className="text-right" /> : <span className="text-right">{duration(to_ms - from_ms)}</span>}
      <span className="text-right text-xs text-faint max-sm:hidden">{to_ms === null ? "now" : <Ago ms={to_ms} />}</span>
    </li>
  );
}

function Note({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex items-start gap-2.5 border-t bg-warn-tint px-(--gutter) py-3">
      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
      <div className="min-w-0 max-w-[72ch]">
        <p className="font-medium">{title}</p>
        <div className="text-muted-foreground">{children}</div>
      </div>
    </div>
  );
}

/** What it still gets while it is held off. */
function Rest({ until }: { until: number }) {
  const left = until - useNow();
  const one = "one job at a time until the steps of one start.";
  return <span suppressHydrationWarning>{left > 0 ? `It gets no job for another ${duration(Math.max(1000, Math.ceil(left / 1000) * 1000)).replace(".0", "")}, and then ${one}` : `It gets ${one}`}</span>;
}

function Notes({ host, upgrade, trouble, offline, heldOff }: { host: Host | null; upgrade: string | null; trouble: string | null; offline: boolean; /** Until when. */ heldOff: number | null }) {
  const over = host?.host.over_cap;
  const removing = Boolean(host?.uninstall_requested_ms);
  const excess = over ? [over.cpu_millis > 0 && cores(over.cpu_millis), over.memory_bytes > 0 && `${bytes(over.memory_bytes)} of memory`, over.disk_bytes > 0 && `${bytes(over.disk_bytes)} of disk`].filter(Boolean).join(" and ") : "";
  return (
    <>
      {removing ? (
        <Note title="This worker is being removed">
          It finishes the jobs it has. Then its identity is revoked and it leaves the list. Its files stay on the machine until you run there:
          <Command text="sudo sentinel-worker uninstall" />
        </Note>
      ) : null}
      {host && offline && !removing ? (
        <Note title="Nothing comes from this machine">
          See whether it is on and reaches the controller. On the machine, this says what the worker does:
          <Command text="systemctl status sentinel-worker" />
        </Note>
      ) : null}
      {host?.connected && !host.ready && !removing ? (
        <Note title="No job can run here">
          The machine is connected, but its sandbox does not work. The reason is on the machine:
          <Command text="systemctl status sentinel-worker" />
        </Note>
      ) : null}
      {host?.connected && host.missing_images.length && !removing ? (
        <Note title={host.missing_images.length === 1 ? "An image cannot be used" : "Images cannot be used"}>
          {host.missing_images.map((image) => (
            <p key={image}>
              <Address>{image}</Address>
            </p>
          ))}
          The worker could not fetch or prepare what Docker or GitHub's runner starts from. A job with Docker fails here and says why, and a runner does not start. Other jobs run. The reason is in the worker's log:
          <Command text="journalctl -u sentinel-worker -n 100" />
        </Note>
      ) : null}
      {host?.outdated && upgrade && !removing ? (
        <Note title="Its version is not the controller's">
          Run this on the machine:
          <Command text={upgrade} />
        </Note>
      ) : null}
      {heldOff ? (
        <Note title="It lost several jobs in a row">
          Other workers then ran them, so the fault is likely here. <Rest until={heldOff} />
          {host ? (
            <>
              {" "}
              Take jobs again ends this at once. On the machine, this says what went wrong:
              <Command text="journalctl -u sentinel-worker -n 100" />
            </>
          ) : null}
        </Note>
      ) : null}
      {over?.over ? <Note title="It holds more than its limits allow">The jobs that run are {excess} over. They go on, and nothing new starts here until it fits.</Note> : null}
      {trouble ? <Note title="Something may be wrong with this machine">{trouble}</Note> : null}
    </>
  );
}

function Rail({ of }: { of: Machine }) {
  const { host, work, arch, pool, poolKind } = of;
  const { cpu, memory, disk } = loadOf(of);
  const transport = work?.transport;
  const share = (pair: [number, number] | null) => (pair ? shareOf(pair) : "Not known");
  return (
    <>
      <Section title={host ? "In use by jobs" : "In use by your jobs"}>
        <Facts>
          {cpu ? <CoreTicks cores={Math.round(cpu[1] / 1000)} busy={of.connected ? cpu[0] / 1000 : 0} state={!of.connected ? "offline" : work?.draining ? "draining" : "online"} className="mb-1" /> : null}
          <Fact label="Cores">{cpu ? `${Math.round(cpu[0] / 100) / 10} of ${Math.round(cpu[1] / 100) / 10}` : "Not known"}</Fact>
          <Fact label="Memory">{share(memory)}</Fact>
          {host || disk ? <Fact label="Scratch disk">{share(disk)}</Fact> : null}
          {host && work ? <Fact label="Caches it holds">{bytes(work.cache_bytes)}</Fact> : null}
        </Facts>
      </Section>
      <Section title="Machine">
        <Facts>
          <Fact label="Processor">{arch}</Fact>
          <Fact label="Pool">
            {pool}
            {host && poolKind ? <span className="text-faint">, {poolKind === "dedicated" ? "one organization" : "shared"}</span> : null}
          </Fact>
          <Fact label="Labels">{work?.labels.length ? work.labels.join(", ") : "None"}</Fact>
          {host ? <Fact label="Sandboxes">{host.isolation.length ? host.isolation.map((kind) => ISOLATION[kind] ?? kind).join(", ") : "None work"}</Fact> : null}
          {hasNetwork(of) === null ? null : <Fact label="Network for jobs">{hasNetwork(of) ? "Yes" : "No"}</Fact>}
          <Fact label="Others can get root">{isExposed(of) ? "Yes" : "No"}</Fact>
          <Fact label="Version">{versionOf(of) ?? "Not known"}</Fact>
          {host ? (
            <Fact label="Added">
              <Ago ms={host.enrolled_ms} />
            </Fact>
          ) : null}
        </Facts>
      </Section>
      {of.connected && (transport || host?.source) ? (
        <Section title="Connection">
          <Facts>
            {host?.source ? <Fact label="From">{host.source}</Fact> : null}
            {transport?.rtt_ns ? <Fact label="Round trip">{Math.round(transport.rtt_ns / 1e5) / 10} ms</Fact> : null}
            {transport ? <Fact label="Reconnects">{transport.reconnects}</Fact> : null}
          </Facts>
        </Section>
      ) : null}
    </>
  );
}
