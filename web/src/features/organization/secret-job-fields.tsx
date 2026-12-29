"use client";
import { useEffect, useState } from "react";
import { get } from "@/api/browser";
import type { PipelineState } from "@/api/sources";
import type { Pipeline, RunPage } from "@/api/types";
import { Field, type Wiring } from "@/components/form/field";
import type { Problems } from "@/components/form/use-form";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";

const ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
/** No name of a job or a step, so it can stand for one that is typed. */
const OTHER = "*";

export interface KnownJobs {
  /** The steps of every job that is known, by the job's name. */
  jobs: Map<string, string[]>;
  /** Nothing more comes: a name that is not here is not there. */
  all: boolean;
}

/** What is wrong with the two, and what they say. */
export function readJob(values: Record<string, string>): { job: string; step: string; wrong: Problems } {
  const [job, step] = [(values.job ?? "").trim(), (values.step ?? "").trim()];
  return {
    job,
    step,
    wrong: {
      ...(values.job !== undefined && values.jobChoice === OTHER && !job ? { job: "Enter the job's name." } : job && !ID.test(job) ? { job: "This is not a job's name." } : null),
      ...(values.stepChoice === OTHER && !step ? { step: "Enter the step's ID." } : step && !ID.test(step) ? { step: "This is not a step's ID." } : null),
    },
  };
}

/**
 * The jobs of a repository: those of its default branch, which only an administrator may read, and those of its newest
 * run, which also says their steps.
 */
export function useKnownJobs(slug: string, repo: string): KnownJobs {
  const [known, setKnown] = useState<KnownJobs>({ jobs: new Map(), all: false });
  useEffect(() => {
    const stop = new AbortController();
    const branch = async () => {
      const found = await get<PipelineState>(`/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(repo)}/pipeline`, stop.signal);
      return found.ok ? found.value.pipelines.flatMap(({ jobs }) => jobs.map((job): [string, string[]] => [job, []])) : [];
    };
    const newest = async () => {
      const found = await get<RunPage>(`/api/v1/runs?limit=1&repository=${encodeURIComponent(`${slug}/${repo}`)}`, stop.signal);
      const run = found.ok ? found.value.runs[0] : undefined;
      if (!run) return [];
      const pipeline = await get<Pipeline>(`/api/v1/runs/${run.id}/pipeline`, stop.signal);
      return pipeline.ok ? pipeline.value.jobs.map(({ name, steps }): [string, string[]] => [name.split(" (")[0]!, steps.map(({ id }) => id)]) : [];
    };
    // Each as it comes: the default branch is read from its Git server.
    const add = (found: [string, string[]][]) =>
      setKnown(({ jobs, all }) => {
        const next = new Map(jobs);
        for (const [job, steps] of found) if (steps.length || !next.has(job)) next.set(job, steps);
        return { jobs: next, all };
      });
    Promise.all([branch().then(add), newest().then(add)]).then(
      () => setKnown(({ jobs }) => ({ jobs, all: true })),
      () => {},
    );
    return () => stop.abort();
  }, [slug, repo]);
  return known;
}

/** One of the names there are, or another that is typed: a pipeline that uses it may still be on its way. */
function Named({ wiring, name, every, other, names }: { wiring: Wiring; name: string; every: string; other: string; names: string[] }) {
  const [choice, setChoice] = useState("");
  const typed = choice === OTHER;
  return (
    <div className="flex flex-col gap-2">
      <NativeSelect {...(typed ? { id: wiring.id } : wiring)} name={typed ? `${name}Choice` : name} value={choice} onChange={(event) => setChoice(event.target.value)} className="w-full">
        <option value="">{every}</option>
        {names.map((each) => (
          <option key={each}>{each}</option>
        ))}
        <option value={OTHER}>{other}</option>
      </NativeSelect>
      {typed ? <Input {...wiring} id={undefined} aria-label={other.replace("…", "")} name={name} autoFocus autoComplete="off" autoCapitalize="none" spellCheck={false} /> : null}
    </div>
  );
}

/** Which job gets a secret, and which of its steps. */
export function JobFields({ known, problems }: { known: KnownJobs; problems: Problems }) {
  const [at, setAt] = useState({ job: "", step: "" });
  const missing = known.all && ID.test(at.job) && !known.jobs.has(at.job);
  return (
    <div
      className="grid items-start gap-4 sm:grid-cols-2"
      onChange={(event) => {
        const { name, value } = event.target as unknown as HTMLInputElement;
        if (name === "job") setAt({ job: value.trim(), step: "" });
        // Turning to a typed name leaves the one that was chosen.
        else if (name === "jobChoice") setAt({ job: "", step: "" });
      }}
    >
      <Field label="Job" hint={missing ? <span className="text-warn">No job of that name yet. It gets the secret once there is one.</span> : "It still has to name the secret in the pipeline."} error={problems.job}>
        {(wiring) => <Named wiring={wiring} name="job" every="Every job" other="Another job…" names={[...known.jobs.keys()]} />}
      </Field>
      {at.job ? (
        <Field label="Step" error={problems.step}>
          {(wiring) => <Named key={at.job} wiring={wiring} name="step" every="Every step" other="Another step…" names={known.jobs.get(at.job) ?? []} />}
        </Field>
      ) : null}
    </div>
  );
}
