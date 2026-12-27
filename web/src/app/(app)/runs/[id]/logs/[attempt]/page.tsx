import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import { notFound } from "next/navigation";
import { cache } from "react";
import type { AttemptSteps, Failure, LogOutline, LogPage as Page, Pipeline, RunSnapshot } from "@/api/types";
import { LogPage } from "@/components/log/log-page";
import type { Finding } from "@/components/log/log-rail";
import { Problem } from "@/components/page/load";
import { LOG_TIMES_COOKIE, LOG_WRAP_COOKIE } from "@/components/shell/cookies";
import { TopBar } from "@/components/shell/top-bar";
import type { LogStep } from "@/features/logs/document";
import { around } from "@/features/logs/given";
import type { Given, Spot } from "@/features/logs/store";
import { runHref, runsHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { late } from "@/server/late";

type Props = PageProps<"/runs/[id]/logs/[attempt]">;

/** Lines before the one that is looked for that come with the page, so that it is on the screen without scrolling. */
const BEFORE = 12;
const FIRST = 120;
/** Of a log that is still written: about as many as a screen holds. */
const LAST = 30;
const BEYOND = Number.MAX_SAFE_INTEGER;

const readRun = cache((id: string) => {
  if (!/^run_[0-9a-f-]{36}$/.test(id)) notFound();
  return read<RunSnapshot>(`/api/v1/runs/${id}/wait`).then(required);
});

/** The job an attempt belongs to. The run names only current attempts; an earlier one knows its own job. */
const jobOf = cache(async (id: string, attempt: string) => {
  if (!/^att_[0-9a-f-]{36}$/.test(attempt)) notFound();
  const run = await readRun(id);
  if (!run.ok) return run;
  const { jobs } = run.value.run;
  const current = jobs.find((job) => job.attempt === attempt);
  if (current) return { ok: true as const, value: { run: run.value, job: current, earlier: false } };
  const account = await required(await read<Failure>(`/api/v1/attempts/${attempt}/failure?budget=1&limit=1`));
  if (!account.ok) return account;
  const job = jobs.find((candidate) => candidate.id === account.value.job);
  if (!job) notFound();
  return { ok: true as const, value: { run: run.value, job, earlier: true } };
});

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { id, attempt } = await params;
  const found = await jobOf(id, attempt);
  return { title: found.ok ? `Log of ${found.value.job.name}` : "Log" };
}

export default async function LogRoute({ params, searchParams }: Props) {
  const { id, attempt } = await params;
  const found = await jobOf(id, attempt);
  if (!found.ok) {
    return (
      <>
        <TopBar trail={[{ label: "Runs", href: runsHref() }, { label: "Run", href: runHref(id) }]} page="Log" heading />
        <Problem fault={found.error} what="this attempt" />
      </>
    );
  }
  const { run, job, earlier } = found.value;
  const { seq, row, to, q } = await searchParams;
  const live = !earlier && !job.terminal;
  const reason = earlier ? null : job.failure;
  const asked = number(seq) ? { seq: number(seq), row: number(row) } : null;
  const failedAt = reason?.log_seq ?? null;
  // Without a line that states the error the page opens where the step stopped: later steps may have written since.
  const endLine = failedAt === null ? (reason?.end_line ?? null) : null;
  let goal: Spot | null = asked ?? (failedAt === null ? null : { seq: failedAt, row: 0 });

  const logs = `/api/v1/attempts/${attempt}/logs`;
  const first = async () => {
    let after = 0;
    if (!goal) {
      if (!live && endLine === null) return null;
      const end = await read<Page>(`${logs}?line=${endLine ?? BEYOND}&limit=1`);
      if (!end.ok || !end.value.seek) return null;
      if (endLine === null) after = Math.max(0, end.value.seek.after - LAST);
      else goal = { seq: end.value.seek.after + 1, row: 0 };
    }
    if (goal) after = Math.max(0, goal.seq - 1 - BEFORE);
    const page = await read<Page>(`${logs}?after=${after}&limit=${FIRST}`);
    return page.ok ? around({ page: page.value, after }, goal?.seq ?? null) : null;
  };
  const [settled, pipeline, outline, page, account] = await Promise.all([
    read<AttemptSteps>(`/api/v1/attempts/${attempt}/steps`),
    read<Pipeline>(`/api/v1/runs/${id}/pipeline`),
    read<LogOutline>(`${logs}/outline?points=512`),
    first(),
    !live && job.state !== "passed" ? late(read<Failure>(`/api/v1/attempts/${attempt}/failure`)) : null,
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

  // The line that is looked for, or else the newest, says which step the page opens in.
  const frames = page?.page.frames ?? [];
  const sought = goal?.seq ?? Infinity;
  const frame = frames.findLast((each) => each.seq <= sought) ?? frames[0];
  const open = frame ? [frame.step] : steps.length === 1 ? [steps[0]!.index] : steps.filter(({ outcome }) => outcome && outcome !== "passed" && outcome !== "not_run" && outcome !== "skipped").map(({ index }) => index);
  let given: Given | null = page && frame ? { ...page, step: frame.step } : null;
  if (!given && !live && open.length) {
    // Otherwise what is below it moves down when its lines come.
    const begin = await read<Page>(`${logs}?step=${open[0]}&after=0&limit=${FIRST}`);
    if (begin.ok && begin.value.frames.length) given = { ...around({ page: begin.value, after: 0 }, 0), step: open[0]! };
  }
  const error = failedAt === null ? null : { seq: failedAt, row: rowOf(given?.page, failedAt, reason!.log_line) };
  const stopped = endLine !== null && goal ? { seq: goal.seq, row: rowOf(given?.page, goal.seq, endLine) } : null;
  const last = typeof to === "string" && /^\d{1,15}\.\d{1,9}$/.test(to) ? to.split(".").map(Number) : null;
  const [jar, sent] = await Promise.all([cookies(), headers()]);
  const wrap = jar.get(LOG_WRAP_COOKIE)?.value;
  const report = account?.now?.ok ? account.now.value : null;

  return (
    <LogPage
      key={attempt}
      initial={run}
      attempt={attempt}
      job={job.name}
      earlier={earlier}
      steps={steps}
      points={outline.ok ? outline.value.points : []}
      complete={(outline.ok && outline.value.complete) || (page?.page.complete ?? false)}
      expired={outline.ok ? (outline.value.expired_ms ?? null) : null}
      given={given}
      nonce={sent.get("x-nonce") ?? undefined}
      open={open}
      start={asked ?? error ?? stopped ?? (live ? "end" : "start")}
      selection={asked && !(asked.seq === failedAt && row === undefined) ? { from: asked, to: last ? { seq: last[0]!, row: last[1]! } : asked } : null}
      search={typeof q === "string" ? q.slice(0, 256) : ""}
      reason={reason}
      error={error}
      look={{ wrap: wrap ? wrap === "1" : null, times: jar.get(LOG_TIMES_COOKIE)?.value === "1", phone: /Mobi/.test(sent.get("user-agent") ?? "") }}
      findings={report ? findingsOf(report) : []}
    />
  );
}

const number = (value: string | string[] | undefined) => (typeof value === "string" && /^\d{1,15}$/.test(value) ? Number(value) : 0);

/** Which of its frame's lines a line of the whole log is. */
function rowOf(page: Page | undefined, seq: number, line: number | null): number {
  if (!page || line === null || page.first_line === null) return 0;
  const before = page.frames.filter((frame) => frame.seq < seq).reduce((lines, { text }) => lines + text.split("\n").length - 1, page.first_line);
  return Math.max(0, line - before);
}

const MOST_FINDINGS = 20;

function findingsOf({ reports }: Failure): Finding[] {
  return reports
    .flatMap(({ report }) => report.diagnostics)
    .flatMap(({ severity, message, source, evidence }): Finding[] => {
      const seq = evidence?.[0]?.start.sequence;
      return seq === undefined ? [] : [{ severity: severity === "warning" ? "warning" : "error", message: message.split("\n")[0]!, place: source ? `${source.path}${source.line ? `:${source.line}` : ""}` : null, seq }];
    })
    .slice(0, MOST_FINDINGS);
}
