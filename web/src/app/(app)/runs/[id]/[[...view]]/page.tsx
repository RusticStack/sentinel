import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import { notFound } from "next/navigation";
import { cache } from "react";
import { openingPath, type RunDetails, type RunOpening, runDetailsPath } from "@/api/aggregate";
import type { Approvals } from "@/api/types";
import { Problem } from "@/components/page/load";
import { RunView } from "@/components/run/run-view";
import { LOG_TIMES_COOKIE, LOG_WRAP_COOKIE } from "@/components/shell/cookies";
import { TopBar } from "@/components/shell/top-bar";
import { titleOf } from "@/features/runs/names";
import { shortId } from "@/lib/format";
import { runsHref } from "@/lib/routes";
import { stateLabel } from "@/lib/states";
import { read, readAggregate, required } from "@/server/controller";
import { late } from "@/server/late";

type Props = PageProps<"/runs/[id]/[[...view]]">;

/** `/runs/{id}` chooses what it opens, `/runs/{id}/jobs/{job}` opens a job, and `/runs/{id}/summary` none. */
async function askedFor({ params, searchParams }: Props): Promise<{ id: string; path: string; summary: boolean }> {
  const { id, view = [] } = await params;
  const [kind, job] = view;
  const summary = kind === "summary" && view.length === 1;
  if (!/^run_[0-9a-f-]{36}$/.test(id) || (view.length && !summary && !(kind === "jobs" && view.length === 2))) notFound();
  if (summary) return { id, summary, path: openingPath(id, { view: "summary" }) };
  const { attempt, seq, row } = await searchParams;
  return { id, summary, path: openingPath(id, { job, attempt: one(attempt), seq: one(seq), row: one(row) }) };
}
const one = (value: string | string[] | undefined) => (typeof value === "string" ? value : undefined);

const open = cache((path: string) => readAggregate<RunOpening>(path).then(required));

export async function generateMetadata(props: Props): Promise<Metadata> {
  const run = await open((await askedFor(props)).path);
  return { title: run.ok ? `${stateLabel(run.value.snapshot.run.state)}: ${titleOf(run.value.snapshot.run)}` : "Run" };
}

export default async function RunPage(props: Props) {
  const { id, path, summary } = await askedFor(props);
  const readDetails = () => late(readAggregate<RunDetails>(runDetailsPath(id)));
  const early = summary ? readDetails() : null;
  const [run, { q }, jar, sent] = await Promise.all([open(path), props.searchParams, cookies(), headers()]);
  if (!run.ok) {
    return (
      <>
        <TopBar trail={[{ label: "Runs", href: runsHref() }]} page={shortId(id)} />
        <h1 className="px-(--gutter) pt-5 pb-4 text-xl">Run {shortId(id).slice(4)}</h1>
        <Problem fault={run.error} what="this run" />
      </>
    );
  }
  const { snapshot, pipeline, opened } = run.value;
  // Most runs ask nothing. The run is the same for all its readers, so who may answer is a read of its own.
  const asks = snapshot.run.jobs.some(({ approval }) => approval?.state === "waiting") ? await read<Approvals>(`/api/v1/approvals?run=${id}`) : null;
  const wrap = jar.get(LOG_WRAP_COOKIE)?.value;
  return (
    <RunView
      key={path}
      initial={snapshot}
      pipeline={pipeline}
      first={opened}
      asks={asks}
      details={opened ? null : await (early ?? readDetails())}
      look={{ wrap: wrap ? wrap === "1" : null, times: jar.get(LOG_TIMES_COOKIE)?.value === "1", phone: /Mobi/.test(sent.get("user-agent") ?? "") }}
      search={one(q)?.slice(0, 256) ?? ""}
      nonce={sent.get("x-nonce") ?? undefined}
    />
  );
}
