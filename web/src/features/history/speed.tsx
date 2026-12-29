import Form from "next/form";
import type { Route } from "next";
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
import { count, duration, NONE } from "@/lib/format";
import { compareHref, durationsHref } from "@/lib/places";
import { logHref, runHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { runsOf, type Where } from "@/server/history";
import { repositoryPath } from "@/server/organizations";
import { LengthBar, RunBars, TwoBars } from "./charts";
import { Filters, WindowSelect } from "./frame";
import { causeOf, type JobSpeed, lengthsOf, medianOf, pipelinesOf, type Point, speedOf, type Turn, turnOf, withinOf } from "./measure";
import { changeOf, nanos, PHASES } from "./phases";
import { dateOf, speedSentence, turnedWords } from "./words";
import { TableSkeleton } from "@/components/table/skeleton";
import { Soon } from "@/server/soon";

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
  /** The page of the repository that this is a part of. */
  inside?: Route;
}

/** Is this repository getting slower, and which job is it? */
export async function Speed({ where, runs, job, pipeline, inside }: Asked) {
  const { repo } = where;
  const answer = await runsOf(where, runs);
  if (!answer.ok) {
    return (
      <>
        <PageHead title="The runs could not be read" part={Boolean(inside)} />
        <Problem fault={answer.error} what={`the runs of ${repo}`} />
      </>
    );
  }
  const pipelines = pipelinesOf(answer.value);
  const chosen = pipelines.find((name) => (name ?? "") === pipeline) ?? pipelines[0] ?? null;
  const all = answer.value.filter((run) => run.pipeline === chosen);
  const jobs = speedOf(all);
  const of = job ? jobs.find(({ name }) => name === job) : undefined;
  const points = job ? (of?.points ?? []) : lengthsOf(all);
  const turned = job ? (of?.turn ?? null) : turnOf(points);
  const turn = turned && (job ? turned : { ...turned, at: causeOf(turned, jobs, all).at });
  const query = { repo, runs, pipeline: pipelines.length > 1 ? (chosen ?? "") : undefined };
  const filters = (
    <Filters action={inside ?? "/history"} repo={repo} fixed={Boolean(inside)} label={inside && "Which runs"}>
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
        part={Boolean(inside)}
        title={speedSentence(job ? `${job} of ${repo}` : repo, points, turn)}
        facts={
          <>
            {!turn && !job && turnedWords(jobs) ? <span className="mb-1 block text-foreground">{turnedWords(jobs)}, which the whole run does not show.</span> : null}
            {turn ? <Change turn={turn} points={points}>{job ? null : turnedWords(jobs)}</Change> : null}
            {points.length ? `The median of ${count(points.length, "run")} that ${job ? "passed, from the worker until the job ended" : "got through, from when they were queued until their last job ended"}.` : "Only runs that got through are measured: one that failed ended early."}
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
      {job ? <Soon fallback={<TableSkeleton label="Reading the attempts" rows={6} />}>{() => Attempts({ where, runs, job, turn, passed: new Set(points.map(({ run }) => run.id)) })}</Soon> : <Jobs jobs={jobs} query={query} all={all} />}
    </>
  );
}

/** The run that brought the new length: where to look for the reason. */
function Change({ turn, points, children }: { turn: Turn; points: Point[]; children: ReactNode }) {
  // Runs that failed can lie between the two: what made the difference came after this one.
  const last = points[points.findIndex(({ run }) => run === turn.at.run) - 1]?.run;
  const { run } = turn.at;
  return (
    <span className="mb-1 block text-foreground">
      {children ? <>{children}. </> : null}The first to pass at the new length was{" "}
      <Link href={runHref(run.id)} className="underline decoration-line-strong hover:decoration-current">
        {titleOf(run)}
      </Link>{" "}
      (#{run.number}
      {run.author ? `, ${run.author}` : null}){last ? <>, after <Link href={runHref(last.id)} title={titleOf(last)} className="underline decoration-line-strong hover:decoration-current">#{last.number}</Link></> : null}.
    </span>
  );
}

function Jobs({ jobs, query, all }: { jobs: JobSpeed[]; query: Record<string, string | undefined>; all: RunSummary[] }) {
  if (!jobs.length) return <Empty title={all.length ? "No job has passed in these runs." : "This repository has no runs yet."} className="border-t" />;
  const { axis } = axisFor(jobs.map(({ within }) => within));
  const columns: Column<JobSpeed>[] = [
    { head: "Job", width: "w-[28%]", cell: ({ name }) => <Link href={durationsHref({ ...query, job: name })} title={name} className="block truncate hover:underline">{name}</Link> },
    { head: "Takes", width: "w-24", align: "end", phone: "side", cell: ({ median }) => duration(median) },
    { head: "Getting ready, then its steps", phone: "off", cell: ({ ready, median, within, turn }) => <LengthBar ready={ready} whole={median} within={within} axis={axis} slower={Boolean(turn && turn.by > 0)} /> },
    { head: "19 of 20 within", width: "w-32", align: "end", priority: 2, phone: "off", cell: ({ within }) => <span className="text-muted-foreground">{duration(within)}</span> },
    { head: "Than before", width: "w-56", cell: ({ turn }) => <Changed turn={turn} /> },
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
  turn ? <span className={turn.by > 0 ? "text-warn" : "text-pass"}>{`${duration(Math.abs(turn.by))} ${turn.by > 0 ? "longer" : "shorter"} since ${dateOf(turn.at.run.created_ms)}`}</span> : <span className="text-faint">About the same</span>;

/** Where the time of one job goes, and its attempts, two of which can be compared. */
async function Attempts({ where, runs, job, turn, passed }: { where: Where; runs: string; job: string; turn: Turn | null; /** The runs in which it did. */ passed: Set<string> }) {
  const durations = await required(await read<Durations>(`${repositoryPath(where.tenant, where.name)}/durations?${new URLSearchParams({ runs, job })}`));
  return (
    <Load of={durations} what={`the attempts of ${job}`}>
      {({ jobs, unreadable }) => {
        const found = jobs.find((each) => each.job === job);
        const samples = found?.samples ?? [];
        if (!found || !samples.length) return <Empty title={`No run in this window has a finished attempt of ${job}.`} className="border-t" />;
        return (
          <>
            <Phases of={found} turn={turn} passed={passed} />
            <Section title="Attempts" aside={samples.length > MOST_ATTEMPTS ? `The newest ${MOST_ATTEMPTS} of ${samples.length}` : null}>
              <Pick repo={where.repo} samples={samples} turn={turn} passed={passed} />
              {unreadable ? <p className="px-(--gutter) py-3 text-xs text-warn">{count(unreadable, "attempt")} could not be read and {unreadable === 1 ? "is" : "are"} left out.</p> : null}
            </Section>
          </>
        );
      }}
    </Load>
  );
}

/** Once the job turned, the medians on both sides of it: which phase it was is the next question. */
function Phases({ of, turn, passed }: { of: JobDurations; turn: Turn | null; passed: Set<string> }) {
  const samples = (of.samples ?? []).filter(({ run }) => passed.has(run));
  const since = turn?.at.run.created_ms ?? 0;
  const rows = SHOWN.flatMap((phase) => {
    const took = (from: number, to: number) => samples.flatMap(({ created_ms, timings_ns }) => (created_ms >= from && created_ms < to && timings_ns[phase.key] !== undefined ? [timings_ns[phase.key]! / 1e6] : []));
    const now = took(since, Infinity);
    return now.length ? [{ ...phase, before: medianOf(took(0, since)), now: medianOf(now)!, within: withinOf(now, 0.95)! }] : [];
  });
  if (!rows.length) return null;
  const { axis } = axisFor(rows.flatMap(({ before, within }) => [before ?? 0, within]));
  const sinceDate = turn ? dateOf(since) : "";
  const columns: Column<(typeof rows)[number]>[] = [
    { head: "Phase", width: "w-32", cell: ({ label }) => label },
    ...(turn ? [{ head: `Before ${sinceDate}`, width: "w-32", align: "end", cell: ({ before }) => <span className="text-muted-foreground"><span className="md:hidden">before </span>{before === null ? NONE : duration(before)}</span> } satisfies Column<(typeof rows)[number]>] : []),
    { head: turn ? `Since ${sinceDate}` : "Median", width: "w-32", align: "end", phone: "side", cell: ({ now }) => duration(now) },
    {
      head: turn ? "Before, and since under it" : "On one scale",
      phone: "off",
      cell: ({ before, now, within }) =>
        before === null ? (
          <LengthBar ready={null} whole={now} within={within} axis={axis} />
        ) : (
          <TwoBars before={before} after={now} axis={axis} />
        ),
    },
    turn
      ? { head: "Change", width: "w-40", align: "end", cell: ({ before, now }) => (before === null ? NONE : changeOf((now - before) * 1e6, before * 1e6)) }
      : { head: "19 of 20 within", width: "w-32", align: "end", cell: ({ within }) => <span className="text-muted-foreground"><span className="md:hidden">19 of 20 within </span>{duration(within)}</span> },
  ];
  return (
    <Section title={turn ? "Which phase it is" : "Where its time goes"} aside="Medians of the attempts that passed">
      <DataTable label="Phases of the job" rowKey={({ key }) => key} groups={[{ key: "all", rows }]} columns={columns} />
      <p className="px-(--gutter) pt-2 pb-4 text-xs text-faint">Checkout and image pull run side by side, so the phases can add up to more than the job took.</p>
    </Section>
  );
}

/** The two that are compared unless others are chosen: around the turn, or the newest two. */
function pairOf(all: Sample[], turn: Turn | null, passed: Set<string>): [base: string | undefined, head: string | undefined] {
  const ended = all.filter(({ run }) => passed.has(run));
  // One that failed ended early, and is no measure for the other.
  const samples = ended.length > 1 ? ended : all;
  const at = turn ? samples.findIndex(({ run }) => run === turn.at.run.id) : -1;
  return at >= 0 && samples[at + 1] ? [samples[at + 1]!.attempt, samples[at]!.attempt] : [samples[1]?.attempt, samples[0]?.attempt];
}

function Pick({ repo, samples, turn, passed }: { repo: string; samples: Sample[]; turn: Turn | null; passed: Set<string> }) {
  const [base, head] = pairOf(samples, turn, passed);
  const near = samples.filter(({ attempt }, i) => i < MOST_ATTEMPTS || attempt === base || attempt === head);
  const several = samples.length > 1;
  const nameOf = ({ run, number, fence }: Sample) => `the attempt of #${number}, ${dateOf(samples.find((each) => each.run === run)!.created_ms)}${fence > 1 ? `, attempt ${fence}` : ""}`;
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
    { head: "Run", cell: (sample) => <Link href={logHref(sample.run, sample.attempt)} className="hover:underline">#{sample.number}<span className="text-muted-foreground">, <Ago ms={sample.created_ms} /></span>{sample.fence > 1 ? <span className="text-muted-foreground">, attempt {sample.fence}</span> : null}</Link> },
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
