"use client";
import { useEffect, useState } from "react";
import { get } from "@/api/browser";
import type { PipelineState } from "@/api/sources";
import { Field } from "@/components/form/field";
import type { Problems } from "@/components/form/use-form";
import { Input } from "@/components/ui/input";

const ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;

/** What is wrong with the two, and what they say. */
export function readJob(values: Record<string, string>): { job: string; step: string; wrong: Problems } {
  const [job, step] = [(values.job ?? "").trim(), (values.step ?? "").trim()];
  return {
    job,
    step,
    wrong: {
      ...(job && !ID.test(job) ? { job: "This is not a job's name." } : !job && step ? { job: "Name the job this step belongs to." } : null),
      ...(step && !ID.test(step) ? { step: "This is not a step's ID." } : null),
    },
  };
}

/** Which job gets a secret. The jobs of the default branch are offered; any other can be typed. */
export function JobFields({ slug, repo, problems }: { slug: string; repo: string; problems: Problems }) {
  const [jobs, setJobs] = useState<string[]>([]);
  useEffect(() => {
    const stop = new AbortController();
    // Only an administrator may read it, and nobody has to: the field takes any name.
    get<PipelineState>(`/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(repo)}/pipeline`, stop.signal).then(
      (found) => found.ok && setJobs([...new Set(found.value.pipelines.flatMap(({ jobs }) => jobs))]),
      () => {},
    );
    return () => stop.abort();
  }, [slug, repo]);
  const text = { autoComplete: "off", autoCapitalize: "none", spellCheck: false } as const;
  return (
    <div className="grid items-start gap-4 sm:grid-cols-2">
      <Field label="Job" hint="Empty: every job that names it." error={problems.job}>
        {(wiring) => (
          <>
            <Input {...wiring} {...text} name="job" list={jobs.length ? "jobs-of-repository" : undefined} />
            {jobs.length ? (
              <datalist id="jobs-of-repository">
                {jobs.map((job) => (
                  <option key={job} value={job} />
                ))}
              </datalist>
            ) : null}
          </>
        )}
      </Field>
      <Field label="Step" hint="Empty: every step that names it." error={problems.step}>
        {(wiring) => <Input {...wiring} {...text} name="step" />}
      </Field>
    </div>
  );
}
