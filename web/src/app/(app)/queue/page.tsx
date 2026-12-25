import type { Metadata } from "next";
import { Suspense } from "react";
import type { Loaded } from "@/api/loaded";
import type { Queue } from "@/api/work";
import { KeepCurrent } from "@/features/feed/keep-current";
import { ChooseOrganization } from "@/features/organization/choose";
import { byRun, pauseText } from "@/features/queue/reasons";
import { count, duration, shortId } from "@/lib/format";
import { queueHref, workersHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { chosenOrganizations, repositoriesOf } from "@/server/organizations";
import { Callout } from "@/ui/callout";
import { Link } from "@/ui/link";
import { Problem, Skeleton } from "@/ui/load";
import { Nothing, Page } from "@/ui/page";
import { StateMark } from "@/ui/state";
import { Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Queue" };

/** The oldest jobs read per organization. The controller explains each one, so more would cost it more. */
const LIMIT = 100;

export default async function QueuePage({ searchParams }: PageProps<"/queue">) {
  const { all, chosen, one } = await chosenOrganizations((await searchParams).org);
  return (
    <Page title="Queue">
      <div className="mt-4">
        <ChooseOrganization action="/queue" all={all} one={one} />
      </div>
      <Suspense key={one} fallback={<Skeleton className="mt-6 h-96" label="Reading the queue" />}>
        <Waiting organizations={chosen} />
      </Suspense>
    </Page>
  );
}

async function Waiting({ organizations }: { organizations: string[] }) {
  if (!organizations.length) {
    return (
      <div className="mt-6">
        <Nothing>You are not in an organization yet. Its waiting jobs will be here once somebody adds you to one.</Nothing>
      </div>
    );
  }
  const queues = await Promise.all(
    organizations.map(async (slug) => ({ slug, queue: await required(await read<Queue>(`/api/v1/queue?tenant=${encodeURIComponent(slug)}&limit=${LIMIT}`)) })),
  );
  const failed = queues.flatMap(({ slug, queue }) => (queue.ok ? [] : [{ slug, fault: queue.error }]));
  const answers = queues.flatMap(({ slug, queue }) => (queue.ok ? [{ slug, ...queue.value }] : []));
  const paused = answers.find(({ placement_paused }) => placement_paused)?.placement_paused;
  const total = answers.reduce((sum, queue) => sum + queue.total, 0);
  const shown = answers.reduce((sum, { jobs }) => sum + jobs.length, 0);
  const runs = (
    await Promise.all(
      answers.map(async ({ slug, jobs }) => {
        const names = new Map(jobs.length ? (await repositoriesOf(slug)).repositories.map(({ id, name }) => [id, name]) : []);
        return byRun(jobs).map((run) => ({ ...run, repository: `${slug}/${names.get(run.repo) ?? shortId(run.repo)}` }));
      }),
    )
  )
    .flat()
    .sort((a, b) => b.age_ms - a.age_ms);
  const stuck = runs.some(({ reasons }) => reasons.some((reason) => reason.stuck));

  return (
    <div className="mt-6 space-y-4">
      {failed.map(({ slug, fault }) => (
        <Problem key={slug} fault={fault} what={`the queue of ${slug}`} />
      ))}
      {paused ? <Callout tone="warn" title="No new work starts at the moment.">{`The controller has paused: ${pauseText(paused)}. Jobs that run already go on.`}</Callout> : null}
      {answers.length ? (
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1">
          <p>
            {total ? `${count(total, "job")} waiting in ${count(runs.length, "run")}${shown < total ? `, of which the oldest ${shown} are shown` : ""}.` : "Nothing is waiting."}{" "}
            {stuck ? (
              <>
                Jobs marked with a triangle will not start by themselves: <Link href={workersHref()} className="underline">see the workers</Link>.
              </>
            ) : null}
          </p>
          <KeepCurrent label="Keep this list current" />
        </div>
      ) : null}
      {runs.length ? (
        <Table caption="Waiting jobs by run, oldest first" columns={["Run", "Waiting for", "Why"]}>
          {runs.map(({ run, repository, age_ms, reasons }) => (
            <Row key={run}>
              <Name>
                <Link href={runHref(run)} className="underline">
                  {repository}
                </Link>{" "}
                <span className="font-mono text-small font-normal text-quiet">{shortId(run).slice(4)}</span>
              </Name>
              <Cell label="Waiting for">
                <span className="whitespace-nowrap">{duration(age_ms)}</span>
              </Cell>
              <Cell label="Why">
                <ul className="space-y-0.5">
                  {reasons.map(({ text, stuck, jobs }) => (
                    <li key={text} className="flex items-start gap-2">
                      <StateMark state={stuck ? "infra_failed" : "queued"} className="mt-1 size-4" />
                      <span className="min-w-0">
                        <span className="font-semibold">{count(jobs, "job")}:</span> {text}
                      </span>
                    </li>
                  ))}
                </ul>
              </Cell>
            </Row>
          ))}
        </Table>
      ) : null}
    </div>
  );
}
