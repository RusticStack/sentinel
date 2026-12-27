import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { cache } from "react";
import { type RunDetails, runDetailsPath } from "@/api/aggregate";
import type { RunSnapshot } from "@/api/types";
import { type Late, RunView } from "@/components/run/run-view";
import { TopBar } from "@/components/shell/top-bar";
import { readExcerpt } from "@/features/runs/excerpt";
import { failureGroups } from "@/features/runs/failures";
import { titleOf } from "@/features/runs/names";
import { slotsOf } from "@/features/runs/slots";
import { readTail } from "@/features/runs/tail";
import { shortId } from "@/lib/format";
import { runsHref } from "@/lib/routes";
import { stateLabel } from "@/lib/states";
import { read, readAggregate, required } from "@/server/controller";
import { Problem } from "@/components/page/load";

/** Without `since` the controller answers at once, and with the version the browser goes on from. */
const readRun = cache((id: string) => {
  if (!/^run_[0-9a-f-]{36}$/.test(id)) notFound();
  return read<RunSnapshot>(`/api/v1/runs/${id}/wait`).then(required);
});

export async function generateMetadata({ params }: PageProps<"/runs/[id]">): Promise<Metadata> {
  const run = await readRun((await params).id);
  return { title: run.ok ? `${stateLabel(run.value.run.state)}: ${titleOf(run.value.run)}` : "Run" };
}

/**
 * How long the page waits for what stands beside the run. These reads mostly take a few milliseconds, and a page that is
 * whole when it comes does not move. What takes longer is sent after it, into a place that is kept for it.
 */
const PATIENCE_MS = 250;

async function late<T>(reading: Promise<T>): Promise<Late<T>> {
  let timer: ReturnType<typeof setTimeout>;
  const patience = new Promise<null>((resolve) => (timer = setTimeout(resolve, PATIENCE_MS, null)));
  const now = await Promise.race([reading, patience]).finally(() => clearTimeout(timer));
  return now === null ? { now, later: reading } : { now, later: null };
}

export default async function RunPage({ params }: PageProps<"/runs/[id]">) {
  const { id } = await params;
  const details = late(readAggregate<RunDetails>(runDetailsPath(id)));
  const run = await readRun(id);
  if (!run.ok) {
    return (
      <>
        <TopBar trail={[{ label: "Runs", href: runsHref() }]} page={shortId(id)} />
        <h1 className="px-(--gutter) pt-5 pb-4 text-xl">Run {shortId(id).slice(4)}</h1>
        <Problem fault={run.error} what="this run" />
      </>
    );
  }
  const reason = run.value.finished ? failureGroups(run.value.run.jobs)[0]?.reason : null;
  const excerpt = reason ? late(readExcerpt(read, reason).then((lines) => ({ lines }))) : null;
  const running = run.value.finished ? [] : slotsOf(run.value.run.jobs, []).flatMap((slot) => run.value.run.jobs.find((job) => job.id === slot)?.attempt ?? []);
  // What is late here the browser reads for itself: it has a place, and is out of date when it comes.
  const tails = running.length ? (await late(Promise.all(running.map(async (attempt) => [attempt, await readTail(read, attempt)] as const)))).now : null;
  return <RunView key={id} initial={run.value} tails={Object.fromEntries(tails ?? [])} details={await details} excerpt={excerpt && reason ? { ...(await excerpt), of: reason.attempt } : null} />;
}
