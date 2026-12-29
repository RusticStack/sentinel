"use client";
import { PageHead } from "@/components/page/page-head";
import { Problem } from "@/components/page/load";
import { type Column, DataTable } from "@/components/table/data-table";
import { OPENS, RowLink } from "@/components/table/opens";
import { useRowKeys } from "@/components/table/use-row-keys";
import { useStill } from "@/components/table/use-still";
import { TopBar } from "@/components/shell/top-bar";
import { CoreTicks } from "@/components/time/core-ticks";
import { Elapsed, NotLive } from "@/components/time/elapsed";
import { buttonVariants } from "@/components/ui/button";
import { EllipsisIcon, PlusIcon, TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { MenuButton } from "@/components/ui/menu-button";
import { capital } from "@/lib/in-words";
import { bytes, count } from "@/lib/format";
import { groupBy } from "@/lib/group";
import { queueHref, workerHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { useWorkerActions } from "./controls";
import { FEW, troubleOf } from "./fleet";
import { Bars, CoreLanes, LaneScale } from "./lanes";
import { isExposed, loadOf, type Machine, shareOf, standingOf, versionOf } from "./machines";
import { sentenceOf } from "./sentence";
import { Doing, EverythingShown, MachineMark } from "./standing";
import { type FleetProps, useFleet } from "./use-fleet";

const TAIL = 4;
/** With more cores than this on the scale a tick has no room of its own. */
const TICKS = 40;
const MOST_STUCK = 3;

export const WorkersBar = ({ add }: { add: boolean }) => (
  <TopBar page="Workers">
    {add ? (
      <Link href="/workers/add" className={buttonVariants({ size: "sm" })}>
        <PlusIcon />
        <span>
          Add<span className="max-sm:sr-only"> a worker</span>
        </span>
      </Link>
    ) : null}
  </TopBar>
);

export function WorkersView(props: FleetProps) {
  const { fleet: newest, ran, read, following, reread } = useFleet(props);
  const list = useRowKeys("worker");
  const fleet = useStill(list, newest);
  const { machines, stuck, failed, empty, upgrade } = fleet;
  const { busy, entriesOf, dialog } = useWorkerActions(reread);
  const none = !machines.length && !failed.length;
  const few = machines.length <= FEW;
  const largest = Math.max(1, ...machines.map((machine) => (loadOf(machine).cpu?.[1] ?? 0) / 1000));
  const pools = groupBy(machines, ({ pool }) => pool);

  const columns: Column<Machine>[] = [
    {
      head: "Worker",
      width: "w-[26%]",
      cell: ({ id, name }) => (
        <RowLink href={workerHref(id)} title={name} aria-label={name} className="flex min-w-0">
          {/* Names of machines differ at their end. */}
          <span className="truncate">{name.slice(0, -TAIL)}</span>
          <span className="whitespace-nowrap">{name.slice(-TAIL)}</span>
        </RowLink>
      ),
    },
    { head: "Cores in use", width: few ? "w-64 max-2xl:w-48" : "w-52 max-2xl:w-44", cell: (machine) => <Cores of={machine} largest={largest} /> },
    {
      head: "Memory",
      width: "w-32",
      priority: 3,
      phone: "off",
      cell: (machine) => {
        const { memory } = loadOf(machine);
        return memory && machine.connected ? shareOf(memory) : null;
      },
    },
    {
      head: "Now",
      flows: true,
      cell: (machine) => {
        const trouble = troubleOf(machine.id, ran);
        return (
          <>
            <Doing of={machine} past={ran.past[machine.id]} />
            {trouble ? <span className="block text-xs text-warn max-md:inline max-md:before:content-[',_']">{trouble}</span> : null}
            {isExposed(machine) ? <span className="block text-xs text-muted-foreground max-md:inline max-md:before:content-[',_']">Others can get root</span> : null}
          </>
        );
      },
    },
    ...(few
      ? []
      : [
          {
            head: "Last 30 minutes",
            width: "w-36",
            priority: 2 as const,
            phone: "off" as const,
            cell: (machine: Machine) => {
              const past = ran.past[machine.id];
              return past ? <Bars past={past} cores={(loadOf(machine).cpu?.[1] ?? 0) / 1000} read={read} /> : null;
            },
          },
        ]),
    // A few machines are not worth a heading for each.
    ...(few && pools.size > 1 ? [{ head: "Pool", width: "w-28", priority: 3 as const, phone: "off" as const, cell: ({ pool }: Machine) => <span className="block truncate" title={pool}>{pool}</span> }] : []),
    {
      head: "Version",
      width: "w-32",
      priority: 3,
      cell: (machine) => {
        const version = versionOf(machine);
        if (!version) return null;
        return machine.host?.outdated ? <span className="text-warn">{version}, outdated</span> : version;
      },
    },
    ...(props.all
      ? [
          {
            head: "Actions",
            silent: true,
            width: "w-14",
            align: "end" as const,
            phone: "menu" as const,
            cell: (machine: Machine) =>
              machine.host ? (
                <MenuButton items={() => entriesOf(machine, upgrade)} aria-label={`Actions for ${machine.name}`} aria-disabled={busy === machine.id || undefined} className={buttonVariants({ variant: "ghost", size: "icon-sm" })}>
                  <EllipsisIcon />
                </MenuButton>
              ) : null,
          },
        ]
      : []),
  ];

  return (
    <div ref={list} data-stale={following.since || following.ended ? "" : undefined}>
      <WorkersBar add={props.all && !none} />
      <PageHead
        title={failed.length && !machines.length ? "The workers could not be read" : capital(sentenceOf(fleet.count, machines, stuck.length, props.all))}
        facts={
          following.ended ? (
            <span className="text-warn">
              Your session has ended. <a href="/login?next=/workers" className="underline">Sign in</a>
            </span>
          ) : following.since ? (
            <span className="text-warn"><NotLive since={following.since} busy={false} /></span>
          ) : machines.length ? (
            // How much is free would tell a member that somebody else is there.
            props.all ? (
              <>
                <Capacity machines={machines} />
                <EverythingShown />
              </>
            ) : null
          ) : failed.length ? null : (
            "A worker is a Linux machine of yours that runs the jobs. It connects to the controller by itself and needs no open port."
          )
        }
      />
      {none && props.all ? (
        <div className="px-(--gutter) pb-5">
          <Link href="/workers/add" className={buttonVariants({ variant: "primary" })}>
            <PlusIcon />
            Add a worker
          </Link>
        </div>
      ) : null}
      {failed.map(({ what, fault }) => (
        <div key={what} className="-mb-px">
          <Problem fault={fault} what={what} onRetry={reread} />
        </div>
      ))}
      {stuck.length ? (
        <ul aria-label="Jobs that no worker can run" className="border-t">
          {stuck.slice(0, MOST_STUCK).map((each) => (
            <li key={each.job + each.run} className={cn("flex items-start gap-2.5 bg-warn-tint px-(--gutter) py-2.5 not-first:border-t", OPENS)}>
              <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
              <div className="min-w-0 flex-1">
                <RowLink href={runHref(each.run)} className="font-medium hover:underline">
                  {each.job}
                  {each.place ? <span className="font-normal text-muted-foreground"> in {each.place}</span> : null}
                </RowLink>
                <p className="text-muted-foreground">{capital(each.text)}</p>
              </div>
              <Elapsed since={each.since_ms} className="shrink-0 text-muted-foreground" />
            </li>
          ))}
          {stuck.length > MOST_STUCK ? (
            <li className="border-t bg-warn-tint px-(--gutter) py-2 text-muted-foreground">
              <Link href={queueHref()} className="hover:text-foreground hover:underline">
                {count(stuck.length - MOST_STUCK, "more job")} in the queue
              </Link>
            </li>
          ) : null}
        </ul>
      ) : null}
      {machines.length ? (
        <DataTable
          label="Workers"
          columns={columns}
          rowKey={({ id }) => id}
          opens={({ id }) => workerHref(id)}
          mark={(machine) => <MachineMark of={machine} />}
          groups={
            few || pools.size < 2
              ? [{ key: "all", rows: machines }]
              : [...pools].map(([pool, rows]) => ({ key: pool, rows, head: `Pool ${pool}`, count: rows.length, note: props.all && rows[0]!.poolKind === "dedicated" ? "One organization only" : undefined }))
          }
          below={
            few
              ? ({ id, ...machine }) => {
                  const jobs = ran.jobs[id];
                  const cores = (loadOf({ id, ...machine }).cpu?.[1] ?? 0) / 1000;
                  return jobs && (machine.connected || jobs.jobs.length) ? (
                    <>
                      <CoreLanes ran={jobs} cores={cores} at={read} />
                      <LaneScale />
                    </>
                  ) : null;
                }
              : undefined
          }
        />
      ) : null}
      {empty.length && props.all ? <p className="px-(--gutter) py-3 text-xs text-muted-foreground">No worker is in the {empty.length === 1 ? "pool" : "pools"} {empty.join(", ")}.</p> : null}
      {dialog}
    </div>
  );
}

function Cores({ of, largest }: { of: Machine; largest: number }) {
  const { cpu } = loadOf(of);
  if (!cpu) return <span className="text-faint">Size not known yet</span>;
  const standing = standingOf(of);
  const [busy, all] = [cpu[0] / 1000, cpu[1] / 1000];
  const away = standing === "offline" || standing === "unfit";
  return (
    <span className="flex items-center gap-3 max-md:gap-2">
      <span className="min-w-0 flex-1 max-md:hidden">
        <CoreTicks cores={Math.round(all)} busy={away ? 0 : busy} state={away ? "offline" : standing === "ready" || standing === "held-off" ? "online" : "draining"} solid={largest > TICKS} share={Math.max(0.06, all / largest)} />
      </span>
      <span className={cn("shrink-0 whitespace-nowrap md:w-20", !away && "max-md:after:content-['_cores']")}>{away ? count(Math.round(all), "core") : `${Math.round(busy * 10) / 10} of ${Math.round(all)}`}</span>
    </span>
  );
}

/** Whether there is room: the largest job that could start this moment. */
function Capacity({ machines }: { machines: Machine[] }) {
  const open = machines.flatMap((machine) => (standingOf(machine) === "ready" && machine.work?.free ? [{ name: machine.name, free: machine.work.free }] : []));
  const best = open.toSorted((a, b) => b.free.cpu_millis - a.free.cpu_millis)[0];
  if (!best) return "No worker takes new jobs at the moment.";
  const cores = Math.floor(best.free.cpu_millis / 1000);
  return cores ? `The largest job that could start now has ${count(cores, "core")} and ${bytes(best.free.memory_bytes)} of memory, on ${best.name}.` : "Every core is taken: the next job waits for one to end.";
}
