import type { Metadata } from "next";
import { Suspense } from "react";
import { PageHead } from "@/components/page/page-head";
import { Problem } from "@/components/page/load";
import { WorkersSkeleton } from "@/features/workers/skeleton";
import { WorkersBar, WorkersView } from "@/features/workers/workers-view";
import { session } from "@/server/controller";
import { readFleet, readRan } from "@/server/fleet";

export const metadata: Metadata = { title: "Workers" };

export default async function WorkersPage() {
  const current = await session();
  return (
    <Suspense
      fallback={
        <>
          <WorkersBar add={current.ok && current.value.me.super_admin} />
          <WorkersSkeleton />
        </>
      }
    >
      <Fleet />
    </Suspense>
  );
}

async function Fleet() {
  const answer = await readFleet();
  if (!answer.ok) {
    return (
      <>
        <WorkersBar add={false} />
        <PageHead title="The workers could not be read" />
        <Problem fault={answer.error} what="the workers" />
      </>
    );
  }
  const { fleet, about, all, platform, at } = answer.value;
  const ran = await readRan(fleet.machines.filter(({ work }) => work).map(({ id }) => id));
  return <WorkersView key={about.slugs.join()} initial={{ fleet, ran }} about={about} all={all} platform={platform} at={at} />;
}
