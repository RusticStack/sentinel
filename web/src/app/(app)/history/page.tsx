import type { Metadata } from "next";
import Form from "next/form";
import { Suspense } from "react";
import type { Durations, JobDurations, Percentiles } from "@/api/work";
import { HistoryPage, RepositoryForm, WindowField } from "@/features/history/frame";
import { nanos, PHASES } from "@/features/history/phases";
import { repositoryOf, textOf, windowOf } from "@/features/history/query";
import { count, shortId } from "@/lib/format";
import { durationsHref } from "@/lib/places";
import { logHref, runHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { repositoryPath } from "@/server/organizations";
import { buttonLook } from "@/ui/button";
import { Link } from "@/ui/link";
import { Load, Skeleton } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";
import { Ago } from "@/ui/time";

export const metadata: Metadata = { title: "Job durations" };

const WINDOWS = ["25", "50", "100", "250", "500"];
const SHOWN = PHASES.filter(({ part }) => !part);

export default async function DurationsPage({ searchParams }: PageProps<"/history">) {
  const raw = await searchParams;
  const where = repositoryOf(raw);
  const runs = windowOf(raw, "runs", WINDOWS, "100");
  const job = textOf(raw, "job", 128);
  return (
    <HistoryPage view="durations" title="Job durations" repo={where?.repo ?? null}>
      <RepositoryForm action="/history" label="Choose what to measure" submit="Show durations" repo={where?.repo ?? null}>
        <WindowField label="Newest runs" name="runs" value={runs} options={WINDOWS.map((value) => ({ value, label: value }))} />
      </RepositoryForm>
      <div className="mt-6">
        {where ? (
          <Suspense key={`${where.repo} ${runs} ${job}`} fallback={<Skeleton className="h-96" label="Reading durations" />}>
            <Measured repo={where.repo} path={`${repositoryPath(where.tenant, where.name)}/durations?${new URLSearchParams({ runs, ...(job ? { job } : null) })}`} runs={runs} job={job} />
          </Suspense>
        ) : (
          <Nothing>Choose a repository to see how long its jobs take, and in which phase the time goes.</Nothing>
        )}
      </div>
    </HistoryPage>
  );
}

const Both = ({ of }: { of: Percentiles | null | undefined }) =>
  of ? (
    <>
      {nanos(of.p50_ns)}
      <span className="block text-small font-normal text-quiet">
        <span className="sr-only">95th percentile </span>
        {nanos(of.p95_ns)}
      </span>
    </>
  ) : (
    nanos(null)
  );

async function Measured({ repo, path, runs, job }: { repo: string; path: string; runs: string; job: string }) {
  const durations = await required(await read<Durations>(path));
  return (
    <Load of={durations} what={`the job durations of ${repo}`}>
      {({ window, jobs, truncated, unreadable }) =>
        !window.runs ? (
          <Nothing>This repository has no runs yet.</Nothing>
        ) : (
          <>
            <p className="max-w-prose text-quiet">
              From {count(window.runs, "run")}
              {window.oldest_ms ? (
                <>
                  , the first <Ago ms={window.oldest_ms} />
                </>
              ) : null}
              . {job ? null : "Each cell has the median, and under it the time that 95 of 100 attempts stay within. "}Checkout and image pull run side by side, so the duration counts only the longer one.
            </p>
            {truncated ? <p className="mt-2">Only the first 128 job names are shown.</p> : null}
            {unreadable ? <p className="mt-2 text-warn">{count(unreadable, "attempt")} could not be read and {unreadable === 1 ? "is" : "are"} left out.</p> : null}
            {job ? <Attempts repo={repo} runs={runs} job={jobs.find((each) => each.job === job)} name={job} /> : <Jobs repo={repo} runs={runs} jobs={jobs} />}
          </>
        )
      }
    </Load>
  );
}

function Jobs({ repo, runs, jobs }: { repo: string; runs: string; jobs: JobDurations[] }) {
  if (!jobs.length) {
    return (
      <div className="mt-4">
        <Nothing>No job in these runs has finished yet.</Nothing>
      </div>
    );
  }
  return (
    <div className="mt-4">
      <Table caption={`Median and 95th percentile of each job of ${repo}`} columns={["Job", { label: "Attempts", number: true }, { label: "Duration", number: true }, ...SHOWN.map(({ label }) => ({ label, number: true }))]}>
        {jobs.map((each) => (
          <Row key={each.job}>
            <Name>
              <Link href={durationsHref({ repo, runs, job: each.job })} className="underline">
                {each.job}
              </Link>
            </Name>
            <Cell label="Attempts" number>
              {each.attempts}
            </Cell>
            <Cell label="Duration" number>
              <span className="font-semibold">
                <Both of={each.total} />
              </span>
            </Cell>
            {SHOWN.map(({ key, label }) => (
              <Cell key={key} label={label} number>
                <Both of={each.phases[key]} />
              </Cell>
            ))}
          </Row>
        ))}
      </Table>
      <p className="mt-4 text-quiet">Open a job to see its attempts and to compare two of them.</p>
    </div>
  );
}

function Attempts({ repo, runs, job, name }: { repo: string; runs: string; job: JobDurations | undefined; name: string }) {
  const samples = job?.samples ?? [];
  return (
    <div className="mt-6">
      <Part
        title={`Attempts of ${name}`}
        lead={samples.length > 1 ? "Choose two and compare them. The newest is compared with the one before it unless you choose others." : null}
        action={
          <Link href={durationsHref({ repo, runs })} className="underline">
            All jobs
          </Link>
        }
      >
        {samples.length ? (
          <Form action="/history/compare" aria-label="Compare two attempts">
            <input type="hidden" name="repo" value={repo} />
            <Table
              caption={`Attempts of ${name}, newest first`}
              columns={[...(samples.length > 1 ? ["Before", "After"] : []), "Run", "Created", { label: "Duration", number: true }, ...SHOWN.map(({ label }) => ({ label, number: true }))]}
            >
              {samples.map((sample, i) => {
                const run = shortId(sample.run).slice(4);
                const title = `run ${run}${sample.fence > 1 ? `, attempt ${sample.fence}` : ""}`;
                return (
                  <Row key={sample.attempt}>
                    {samples.length > 1 ? (
                      <>
                        <Cell label="Before">
                          <input type="radio" name="base" value={sample.attempt} defaultChecked={i === 1} aria-label={`Before: ${title}`} className="block size-5 accent-ink" />
                        </Cell>
                        <Cell label="After">
                          <input type="radio" name="head" value={sample.attempt} defaultChecked={i === 0} aria-label={`After: ${title}`} className="block size-5 accent-ink" />
                        </Cell>
                      </>
                    ) : null}
                    <Name>
                      <Link href={runHref(sample.run)} className="font-mono text-small underline">
                        {run}
                      </Link>{" "}
                      <Link href={logHref(sample.run, sample.attempt)} className="font-normal underline">
                        {sample.fence > 1 ? `log of attempt ${sample.fence}` : "log"}
                        <span className="sr-only"> of run {run}</span>
                      </Link>
                    </Name>
                    <Cell label="Created">
                      <Ago ms={sample.created_ms} />
                    </Cell>
                    <Cell label="Duration" number>
                      <span className="font-semibold">{nanos(sample.total_ns)}</span>
                    </Cell>
                    {SHOWN.map(({ key, label }) => (
                      <Cell key={key} label={label} number>
                        {nanos(sample.timings_ns[key])}
                      </Cell>
                    ))}
                  </Row>
                );
              })}
            </Table>
            {samples.length > 1 ? (
              <button type="submit" className={buttonLook("primary", "mt-4")}>
                Compare
              </button>
            ) : null}
          </Form>
        ) : (
          <Nothing>No run in this window has a finished attempt of {name}.</Nothing>
        )}
      </Part>
    </div>
  );
}
