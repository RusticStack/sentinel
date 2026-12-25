import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { cache } from "react";
import { type RunDetails, runDetailsPath } from "@/api/aggregate";
import type { RunSnapshot } from "@/api/types";
import { RunView } from "@/features/runs/run-view";
import { read, readAggregate, required } from "@/server/controller";
import { Problem } from "@/ui/load";
import { stateLabel } from "@/lib/states";
import { shortId } from "@/lib/format";

/** Without `since` the controller answers at once, and with the version the browser goes on from. */
const readRun = cache((id: string) => {
  if (!/^run_[0-9a-f-]{36}$/.test(id)) notFound();
  return read<RunSnapshot>(`/api/v1/runs/${id}/wait`).then(required);
});

export async function generateMetadata({ params }: PageProps<"/runs/[id]">): Promise<Metadata> {
  const { id } = await params;
  const run = await readRun(id);
  return { title: run.ok ? `${stateLabel(run.value.run.state)}: run ${shortId(id).slice(4)}` : "Run" };
}

export default async function RunPage({ params }: PageProps<"/runs/[id]">) {
  const { id } = await params;
  const run = await readRun(id);
  if (!run.ok) {
    return (
      <main id="main" className="mx-auto max-w-page px-4 lg:px-6 py-6">
        <h1 className="mb-4 text-title">Run {shortId(id).slice(4)}</h1>
        <Problem fault={run.error} what="this run" />
      </main>
    );
  }
  // Not awaited: the run itself shows at once and its details stream in behind it.
  return <RunView key={id} initial={run.value} details={readAggregate<RunDetails>(runDetailsPath(id))} />;
}
