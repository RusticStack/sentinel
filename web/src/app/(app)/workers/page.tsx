import type { Metadata } from "next";
import { Suspense } from "react";
import { KeepCurrent } from "@/features/feed/keep-current";
import { ChooseOrganization } from "@/features/organization/choose";
import { Cpu, Memory, Standing } from "@/features/workers/parts";
import { count } from "@/lib/format";
import { groupBy } from "@/lib/group";
import { platformHref, workerHref } from "@/lib/places";
import { session } from "@/server/controller";
import { machinesOf } from "@/server/machines";
import { chosenOrganizations } from "@/server/organizations";
import { buttonLook } from "@/ui/button";
import { Link } from "@/ui/link";
import { Problem, Skeleton } from "@/ui/load";
import { Nothing, Page, Part } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Workers" };

export default async function WorkersPage({ searchParams }: PageProps<"/workers">) {
  const [{ all, chosen, one }, current] = await Promise.all([chosenOrganizations((await searchParams).org), session()]);
  const platform = current.ok && current.value.me.super_admin;
  return (
    <Page
      title="Workers"
      action={
        platform ? (
          <div className="flex flex-wrap gap-3">
            <Link href={platformHref("pools")} className={buttonLook()}>
              Pools
            </Link>
            <Link href="/workers/add" className={buttonLook("primary")}>
              Add worker
            </Link>
          </div>
        ) : null
      }
    >
      <div className="mt-4">
        <ChooseOrganization action="/workers" all={all} one={one} />
      </div>
      <Suspense key={one} fallback={<Skeleton className="mt-6 h-96" label="Reading the workers" />}>
        <List organizations={chosen} one={one} platform={platform} />
      </Suspense>
    </Page>
  );
}

async function List({ organizations, one, platform }: { organizations: string[]; one: string | undefined; platform: boolean }) {
  const { machines, failed, empty } = await machinesOf(organizations, !one);
  const pools = groupBy(machines, ({ pool }) => pool);
  const connected = machines.filter((machine) => machine.connected).length;
  return (
    <div className="mt-6">
      <div className="space-y-3 empty:hidden">
        {failed.map(({ what, fault }) => (
          <Problem key={what} fault={fault} what={what} />
        ))}
      </div>
      {machines.length ? (
        <div className="mt-4 mb-6 flex flex-wrap items-center justify-between gap-x-6 gap-y-1">
          <p>
            {connected} of {count(machines.length, "worker")} connected. The load is what running jobs have reserved, of every organization that shares the worker.
          </p>
          <KeepCurrent label="Keep this list current" />
        </div>
      ) : failed.length ? null : (
        <div className="space-y-2">
          <h2 className="text-lead">No workers yet</h2>
          <Nothing>
            {platform
              ? "Jobs wait until a machine is there to run them. Add one: it takes a single command on the machine."
              : "Jobs wait until your organizations may use a machine. Ask the platform's administrators for one."}
          </Nothing>
        </div>
      )}
      {[...pools].map(([pool, list]) => (
        <Part key={pool} title={pool} lead={list[0]!.poolKind === "dedicated" ? "A pool of one organization." : list[0]!.poolKind === "shared" ? "A shared pool." : null}>
          <Table caption={`Workers of ${pool}`} columns={["Worker", "State", "CPU", "Memory", "Jobs", "Version"]}>
            {list.map((machine) => (
              <Row key={machine.id}>
                <Name>
                  <Link href={workerHref(machine.id)} className="underline">
                    {machine.name}
                  </Link>{" "}
                  <span className="text-small font-normal text-quiet">{machine.arch}</span>
                </Name>
                <Cell label="State">
                  <Standing machine={machine} />
                </Cell>
                <Cell label="CPU">
                  <Cpu machine={machine} />
                </Cell>
                <Cell label="Memory">
                  <Memory machine={machine} />
                </Cell>
                <Cell label="Jobs">{machine.work ? machine.work.held_attempts : <span className="text-quiet">not readable</span>}</Cell>
                <Cell label="Version">{machine.software ?? <span className="text-quiet">not reported</span>}</Cell>
              </Row>
            ))}
          </Table>
        </Part>
      ))}
      {empty.length ? <p className="mt-6 text-quiet">Without a worker: {empty.join(", ")}.</p> : null}
    </div>
  );
}
