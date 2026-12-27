import type { Metadata } from "next";
import { Suspense } from "react";
import { type Work, workPath } from "@/api/aggregate";
import type { Pipeline } from "@/api/types";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { TopBar } from "@/components/shell/top-bar";
import { QueueList } from "@/features/queue/queue-list";
import { QueueSkeleton } from "@/features/queue/skeleton";
import { waitingOf } from "@/features/queue/waiting";
import { read, readAggregate, required } from "@/server/controller";
import { scope } from "@/server/scope";

export const metadata: Metadata = { title: "Queue" };

export default async function QueuePage({ searchParams }: PageProps<"/queue">) {
  const { run } = await searchParams;
  return (
    <>
      <TopBar page="Queue" />
      <Suspense fallback={<QueueSkeleton />}>
        <Queue run={typeof run === "string" ? run : null} />
      </Suspense>
    </>
  );
}

async function Queue({ run }: { run: string | null }) {
  const { chosen, narrow } = await scope();
  if (!chosen.length) return <PageHead title="Nothing waits" facts="You are not in an organization yet. Its waiting jobs will be here once somebody adds you to one." />;
  const about = { one: narrow, slugs: chosen };
  const at = Date.now();
  const answer = await required(await readAggregate<Work>(workPath(["queue", "pending", "active", "workers"], about)));
  if (!answer.ok) {
    return (
      <>
        <PageHead title="The queue could not be read" />
        <Problem fault={answer.error} what="the queue" />
      </>
    );
  }
  const waiting = waitingOf(answer.value);
  const selected = (waiting.find((each) => each.run === run) ?? waiting[0])?.run;
  const pipeline = selected ? { run: selected, of: await read<Pipeline>(`/api/v1/runs/${encodeURIComponent(selected)}/pipeline`) } : null;
  return <QueueList key={chosen.join()} initial={answer.value} about={about} at={at} pipeline={pipeline} />;
}
