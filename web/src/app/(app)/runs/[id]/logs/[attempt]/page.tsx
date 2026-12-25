import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { cache } from "react";
import type { AttemptSteps, Failure, Pipeline, Run } from "@/api/types";
import { LogPage, type LogStep } from "@/features/logs/log-page";
import type { Start } from "@/features/logs/view";
import { read, required } from "@/server/controller";
import { Problem } from "@/ui/load";

type Props = PageProps<"/runs/[id]/logs/[attempt]">;

const readRun = cache((id: string) => {
  if (!/^run_[0-9a-f-]{36}$/.test(id)) notFound();
  return read<Run>(`/api/v1/runs/${id}`).then(required);
});

/** The job an attempt belongs to. The run names only current attempts; an earlier one knows its own job. */
const jobOf = cache(async (id: string, attempt: string) => {
  if (!/^att_[0-9a-f-]{36}$/.test(attempt)) notFound();
  const run = await readRun(id);
  if (!run.ok) return run;
  const current = run.value.jobs.find((job) => job.attempt === attempt);
  if (current) return { ok: true as const, value: { job: current, earlier: false } };
  const account = await required(await read<Failure>(`/api/v1/attempts/${attempt}/failure?budget=1&limit=1`));
  if (!account.ok) return account;
  const job = run.value.jobs.find((candidate) => candidate.id === account.value.job);
  if (!job) notFound();
  return { ok: true as const, value: { job, earlier: true } };
});

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { id, attempt } = await params;
  const found = await jobOf(id, attempt);
  return { title: found.ok ? `Log of ${found.value.job.name}` : "Log" };
}

export default async function Page({ params, searchParams }: Props) {
  const { id, attempt } = await params;
  const found = await jobOf(id, attempt);
  if (!found.ok) {
    return (
      <main id="main" className="mx-auto max-w-page px-4 lg:px-6 py-6">
        <h1 className="mb-4 text-title">Log</h1>
        <Problem fault={found.error} what="this attempt" />
      </main>
    );
  }
  const { job, earlier } = found.value;
  const [settled, pipeline] = await Promise.all([
    read<AttemptSteps>(`/api/v1/attempts/${attempt}/steps`),
    read<Pipeline>(`/api/v1/runs/${id}/pipeline`),
  ]);

  // The log itself numbers its steps; names come from what the attempt reported or, before that, from the plan.
  const records = settled.ok && settled.value.present ? settled.value.steps : [];
  const plan = pipeline.ok ? (pipeline.value.jobs.find(({ name }) => name === job.name)?.steps ?? []) : [];
  const steps: LogStep[] = plan.map(({ id }, index) => ({ index, id }));
  for (const { index, id, outcome, exit_code, duration_ns } of records) {
    const at = steps.findIndex((step) => step.index === index);
    const step = { index, id, outcome, exit_code, duration_ns };
    if (at < 0) steps.push(step);
    else steps[at] = step;
  }

  const unfinished = !earlier && !job.terminal;
  const { seq, row, q } = await searchParams;
  const start: Start = number(seq)
    ? { seq: number(seq), row: number(row) }
    : unfinished || (!earlier && job.state !== "passed")
      ? "end"
      : "start";
  return (
    <LogPage
      key={attempt}
      run={id}
      attempt={attempt}
      job={job.name}
      state={earlier ? null : job.state}
      unfinished={unfinished}
      steps={steps}
      start={start}
      search={typeof q === "string" ? q.slice(0, 256) : ""}
    />
  );
}

const number = (value: string | string[] | undefined) => (typeof value === "string" && /^\d{1,15}$/.test(value) ? Number(value) : 0);
