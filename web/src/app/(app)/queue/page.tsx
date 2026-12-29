import type { Metadata } from "next";
import { Suspense } from "react";
import { type Work, workPath } from "@/api/aggregate";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { TopBar } from "@/components/shell/top-bar";
import { QueueList } from "@/features/queue/queue-list";
import { QueueSkeleton } from "@/features/queue/skeleton";
import { readAggregate, required } from "@/server/controller";
import { scope } from "@/server/scope";

export const metadata: Metadata = { title: "Queue" };

export default function QueuePage() {
  return (
    <>
      <TopBar page="Queue" />
      <Suspense fallback={<QueueSkeleton />}>
        <Queue />
      </Suspense>
    </>
  );
}

async function Queue() {
  const { chosen, narrow } = await scope();
  if (!chosen.length) return <PageHead title="Nothing waits" facts="You are not in an organization yet. Its waiting jobs will be here once somebody adds you to one." />;
  const about = { one: narrow, slugs: chosen };
  const at = Date.now();
  const answer = await required(await readAggregate<Work>(workPath(["queue", "pending", "active"], about)));
  if (!answer.ok) {
    return (
      <>
        <PageHead title="The queue could not be read" />
        <Problem fault={answer.error} what="the queue" />
      </>
    );
  }
  return <QueueList key={chosen.join()} initial={answer.value} about={about} at={at} />;
}
