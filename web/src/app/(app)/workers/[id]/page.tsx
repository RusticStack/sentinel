import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { PageHead } from "@/components/page/page-head";
import { Problem } from "@/components/page/load";
import { TopBar } from "@/components/shell/top-bar";
import { WorkersSkeleton } from "@/features/workers/skeleton";
import { WorkerView } from "@/features/workers/worker-view";
import { workersHref } from "@/lib/places";
import { readFleet, readRan } from "@/server/fleet";

export const metadata: Metadata = { title: "Worker" };

export default async function WorkerPage({ params }: PageProps<"/workers/[id]">) {
  const { id } = await params;
  return (
    <Suspense
      fallback={
        <>
          <TopBar trail={[{ label: "Workers", href: workersHref() }]} page="Worker" />
          <WorkersSkeleton />
        </>
      }
    >
      <One id={id} />
    </Suspense>
  );
}

async function One({ id }: { id: string }) {
  const answer = await readFleet(true);
  const machine = answer.ok ? answer.value.fleet.machines.find((each) => each.id === id) : null;
  if (!answer.ok || !machine) {
    const failed = answer.ok ? answer.value.fleet.failed : [{ what: "the workers", fault: answer.error }];
    if (!failed.length) notFound();
    return (
      <>
        <TopBar trail={[{ label: "Workers", href: workersHref() }]} page="Worker" />
        <PageHead title="This worker could not be read" />
        {failed.map(({ what, fault }) => (
          <Problem key={what} fault={fault} what={what} />
        ))}
      </>
    );
  }
  const { fleet, about, all, at } = answer.value;
  // Whether it is slow shows only beside the others. Of them nothing else is needed here.
  const { past, jobs, paces } = await readRan(machine.work ? [id, ...fleet.machines.filter((each) => each.work && each.id !== id).map((each) => each.id)] : [], true);
  const own = <T,>(of: Record<string, T>) => (of[id] ? { [id]: of[id] } : {});
  return <WorkerView id={id} initial={{ fleet: { ...fleet, machines: [machine], stuck: [] }, ran: { past: own(past), jobs: own(jobs), paces: own(paces) } }} about={about} all={all} at={at} />;
}
