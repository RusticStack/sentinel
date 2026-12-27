import Form from "next/form";
import type { ReactNode } from "react";
import type { RunSummary } from "@/api/types";
import type { Durations, JobDurations, Sample } from "@/api/work";
import { Load, Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Section } from "@/components/page/section";
import { type Column, DataTable } from "@/components/table/data-table";
import { axisFor } from "@/components/time/axis";
import { Ago } from "@/components/time/elapsed";
import { Button, buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { NativeSelect } from "@/components/ui/native-select";
import { titleOf } from "@/features/runs/names";
import { count, duration, NONE, shortSha } from "@/lib/format";
import { capital } from "@/lib/in-words";
import { compareHref, durationsHref } from "@/lib/places";
import { logHref, runHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { runsOf, type Where } from "@/server/history";
import { repositoryPath } from "@/server/organizations";
import { LengthBar, RunBars } from "./charts";
import { Filters, WindowSelect } from "./frame";
import { type JobSpeed, passedOf, pipelinesOf, speedOf, type Turn, turnOf } from "./measure";
import { nanos, PHASES } from "./phases";
import { dateOf, speedSentence, turnedWords } from "./words";

export const WINDOWS = ["50", "100", "200", "500"];
const MOST_JOBS = 40;
const MOST_ATTEMPTS = 30;
const SHOWN = PHASES.filter(({ part }) => !part);

interface Asked {
  where: Where;
  runs: string;
  job: string;
  /** Null for the one that most runs are of. */
  pipeline: string | null;
}

/** Is this repository getting slower, and which job is it? */
export async function Speed({ where, runs, job, pipeline }: Asked) {
  const { repo } = where;
  const answer = await runsOf(where, runs);
  if (!answer.ok) {
    return (
      <>
        <PageHead title="The runs could not be read" />
        <Problem fault={answer.error} what={`the runs of ${repo}`} />
      </>
    );
  }
  const pipelines = pipelinesOf(answer.value);
  const chosen = pipelines.find((name) => (name ?? "") === pipeline) ?? pipelines[0] ?? null;
  const all = answer.value.filter((run) => run.pipeline === chosen);
  const jobs = speedOf(all);
  const of = job ? jobs.find(({ name }) => name === job) : undefined;
  const points = job ? (of?.points ?? []) : passedOf(all);
  const turn = job ? (of?.turn ?? null) : turnOf(points);
  const query = { repo, runs, pipeline: pipelines.length > 1 ? (chosen ?? "") : undefined };
  const filters = (
    <Filters action="/history" repo={repo}>
      <WindowSelect name="runs" label="How many runs" value={runs} options={WINDOWS} of="run" />
      {pipelines.length > 1 ? (
        <NativeSelect key={chosen} name="pipeline" aria-label="Pipeline" defaultValue={chosen ?? ""}>
          {pipelines.map((name) => (
            <option key={name} value={name ?? ""}>
              {name ? `Pipeline ${name}` : "The main pipeline"}
            </option>
          ))}
        </NativeSelect>
      ) : null}
      {job ? <input type="hidden" name="job" value={job} /> : null}
    </Filters>
  );
  const label = speedSentence(job || repo, points, turn);
  return (
    <>
      <PageHead
        title={capital(speedSentence(job ? `${job} of ${repo}` : repo, points, turn))}
        facts={
          <>
            {turn ? <Change turn={turn}>{job ? null : turnedWords(jobs)}</Change> : null}
            {points.length ? `The median of ${count(points.length, "run")} that passed${job ? ", from the worker until the job ended" : ", from when they were queued until their last job ended"}.` : "Only runs that passed are measured: one that failed ended early."}
          </>
        }
        actions={
          job ? (
            <Link href={durationsHref(query)} className={buttonVariants({ size: "sm" })}>
              All jobs
            </Link>
          ) : null
        }
      />
      {filters}
      <RunBars points={points} turn={turn} label={`${count(points.length, "run")} one after the other. ${label}.`} />
      {job ? <Attempts where={where} runs={runs} job={job} turn={turn} /> : <Jobs jobs={jobs} query={query} all={all} />}
    </>
  );
}

/** The run that brought the new length: where to look for the reason. */
function Change({ turn, children }: { turn: Turn; children: ReactNode }) {
  const { run } = turn.at;
  return (
    <span className="mb-1 block text-foreground">
      {children ? <>{capital(String(children))}. </> : null}The first at the new length was{" "}
      <Link href={runHref(run.id)} className="underline decoration-line-strong hover:decoration-current">
        {titleOf(run)}
      </Link>{" "}
      (<span className="font-mono text-xs">{shortSha(run.sha)}</span>
      {run.author ? `, ${run.author}` : null}).
    </span>
  );
}

function Jobs({ jobs, query, all }: { jobs: JobSpeed[]; query: Record<string, string | undefined>; all: RunSummary[] }) {
  if (!jobs.length) return <Empty title={all.length ? "No job has passed in these runs." : "This repository has no runs yet."} className="border-t" />;
  const { axis } = axisFor(jobs.map(({ within }) => within));
  const columns: Column<JobSpeed>[] = [
    { head: "Job", width: "w-[28%]", cell: ({ name }) => <Link href={durationsHref({ ...query, job: name })} title={name} className="block truncate hover:underline">{name}</Link> },
    { head: "Median", width: "w-24", align: "end", phone: "side", cell: ({ median }) => duration(median) },
    { head: "Getting ready, then its steps", phone: "off", cell: ({ ready, median, within, turn }) => <LengthBar ready={ready} whole={median} within={within} axis={axis} slower={Boolean(turn && turn.by > 0)} /> },
    { head: "19 of 20 within", width: "w-32", align: "end", priority: 2, phone: "off", cell: ({ within }) => <span className="text-muted-foreground">{duration(within)}</span> },
    { head: "Change", width: "w-56", cell: ({ turn }) => <Changed turn={turn} /> },
    { head: "Passed", width: "w-20", align: "end", priority: 3, phone: "off", cell: ({ points }) => <span className="text-muted-foreground">{points.length}</span> },
  ];
  return (
    <>
      <DataTable label="Jobs, slowest first" columns={columns} rowKey={({ name }) => name} groups={[{ key: "all", rows: jobs.slice(0, MOST_JOBS) }]} />
      {jobs.length > MOST_JOBS ? <p className="px-(--gutter) py-3 text-xs text-muted-foreground">And {count(jobs.length - MOST_JOBS, "faster job")}</p> : null}
    </>
  );
}

const Changed = ({ turn }: { turn: Turn | null }) =>
  turn ? <span className={turn.by > 0 ? "text-warn" : "text-pass"}>{`${duration(Math.abs(turn.by))} ${turn.by > 0 ? "longer" : "shorter"} since ${dateOf(turn.at.run.created_ms)}`}</span> : <span className="text-faint">None</span>;

/** Where the time of one job goes, and its attempts, two of which can be compared. */
async function Attempts({ where, runs, job, turn }: { where: Where; runs: string; job: string; turn: Turn | null }) {
  const durations = await required(await read<Durations>(`${repositoryPath(where.tenant, where.name)}/durations?${new URLSearchParams({ runs, job })}`));
  return (
    <Load of={durations} what={`the attempts of ${job}`}>
      {({ jobs, unreadable }) => {
        const found = jobs.find((each) => each.job === job);
        const samples = found?.samples ?? [];
        if (!found || !samples.length) return <Empty title={`No run in this window has a finished attempt of ${job}.`} className="border-t" />;
        return (
          <>
            <Phases of={found} />
            <Section title="Attempts" aside={samples.length > MOST_ATTEMPTS ? `The newest ${MOST_ATTEMPTS} of ${samples.length}` : null}>
              <Pick repo={where.repo} samples={samples} turn={turn} />
              {unreadable ? <p className="px-(--gutter) py-3 text-xs text-warn">{count(unreadable, "attempt")} could not be read and {unreadable === 1 ? "is" : "are"} left out.</p> : null}
            </Section>
          </>
        );
      }}
    </Load>
  );
}

function Phases({ of }: { of: JobDurations }) {
  const rows = SHOWN.flatMap((phase) => {
    const it = of.phases[phase.key];
    return it ? [{ ...phase, p50: it.p50_ns / 1e6, p95: it.p95_ns / 1e6 }] : [];
  });
  const { axis } = axisFor(rows.map(({ p95 }) => p95));
  return (
    <Section title="Where its time goes" aside="Every attempt that ended">
      <DataTable
        label="Phases of the job"
        rowKey={({ key }) => key}
        groups={[{ key: "all", rows }]}
        columns={[
          { head: "Phase", width: "w-40", cell: ({ label }) => label },
          { head: "Median", width: "w-24", align: "end", phone: "side", cell: ({ p50 }) => duration(p50) },
          { head: "On one scale", phone: "off", cell: ({ p50, p95 }) => <LengthBar ready={null} whole={p50} within={p95} axis={axis} /> },
          { head: "19 of 20 within", width: "w-32", align: "end", cell: ({ p95 }) => <span className="text-muted-foreground"><span className="md:hidden">19 of 20 within </span>{duration(p95)}</span> },
        ]}
      />
      <p className="px-(--gutter) pt-2 pb-4 text-xs text-faint">Checkout and image pull run side by side, so the phases can add up to more than the job took.</p>
    </Section>
  );
}

/** The two that are compared unless others are chosen: around the turn, or the newest two. */
function pairOf(samples: Sample[], turn: Turn | null): [base: string | undefined, head: string | undefined] {
  const at = turn ? samples.findIndex(({ run }) => run === turn.at.run.id) : -1;
  return at >= 0 && samples[at + 1] ? [samples[at + 1]!.attempt, samples[at]!.attempt] : [samples[1]?.attempt, samples[0]?.attempt];
}

function Pick({ repo, samples, turn }: { repo: string; samples: Sample[]; turn: Turn | null }) {
  const [base, head] = pairOf(samples, turn);
  const near = samples.filter(({ attempt }, i) => i < MOST_ATTEMPTS || attempt === base || attempt === head);
  const several = samples.length > 1;
  const nameOf = ({ run, fence }: Sample) => `the attempt ${dateOf(samples.find((each) => each.run === run)!.created_ms)}${fence > 1 ? `, number ${fence}` : ""}`;
  const radio = (name: "base" | "head", label: string, chosen: string | undefined): Column<Sample> => ({
    head: label,
    width: "w-20",
    phone: "side",
    cell: (sample) => (
      <label className="flex items-center gap-1.5 md:h-full">
        <input type="radio" name={name} value={sample.attempt} defaultChecked={sample.attempt === chosen} aria-label={`${label}: ${nameOf(sample)}`} className="size-4 accent-foreground pointer-coarse:size-5" />
        <span aria-hidden="true" className="text-xs text-muted-foreground md:hidden">{label}</span>
      </label>
    ),
  });
  const columns: Column<Sample>[] = [
    { head: "Began", cell: (sample) => <Link href={logHref(sample.run, sample.attempt)} className="hover:underline"><Ago ms={sample.created_ms} />{sample.fence > 1 ? <span className="text-muted-foreground">, attempt {sample.fence}</span> : null}</Link> },
    ...(several ? [radio("base", "Before", base), radio("head", "After", head)] : []),
    { head: "Took", width: "w-24", align: "end", cell: ({ total_ns }) => (total_ns === undefined ? NONE : nanos(total_ns)) },
    ...SHOWN.map(({ key, label }): Column<Sample> => ({ head: label, width: "w-24", align: "end", priority: 3, phone: "off", cell: ({ timings_ns }) => <span className="text-muted-foreground">{nanos(timings_ns[key])}</span> })),
  ];
  const table = <DataTable label="Attempts, newest first" columns={columns} rowKey={({ attempt }) => attempt} groups={[{ key: "all", rows: near }]} />;
  if (!several) return table;
  return (
    <Form action={compareHref({})} aria-label="Compare two attempts">
      <input type="hidden" name="repo" value={repo} />
      {table}
      <div className="px-(--gutter) py-3">
        <Button type="submit">Compare the two</Button>
      </div>
    </Form>
  );
}
