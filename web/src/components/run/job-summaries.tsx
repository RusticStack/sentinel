import { useState } from "react";
import { get } from "@/api/browser";
import type { JobSummary, RunId, Summaries } from "@/api/types";
import { Button } from "@/components/ui/button";
import { ChevronRightIcon } from "@/components/ui/icons";
import { bytes } from "@/lib/format";
import { Section } from "./section";

/** What the steps wrote about themselves, under the job they belong to. */
export function JobSummaries({ run, jobs }: { run: RunId; jobs: JobSummary[] }) {
  return (
    <Section id="summaries" title="Written by the jobs">
      <div className="border-t">
        {jobs.map((job) => (
          <Written key={job.attempt} run={run} job={job} />
        ))}
      </div>
    </Section>
  );
}

function Written({ run, job }: { run: RunId; job: JobSummary }) {
  const [read, setRead] = useState(job.steps);
  const [state, setState] = useState<"idle" | "reading" | string>("idle");
  const steps = read ?? job.steps;
  const open = async () => {
    setState("reading");
    const answer = await get<Summaries>(`/api/v1/runs/${run}/summaries?${new URLSearchParams({ format: "html", job: job.name })}`);
    setState(answer.ok ? "idle" : answer.error.message);
    if (answer.ok) setRead(answer.value.jobs[0]?.steps ?? []);
  };
  return (
    <details open className="group border-b last:border-b-0">
      <summary className="flex min-h-9 cursor-pointer list-none items-center gap-2 px-(--gutter) text-xs -outline-offset-2! transition-colors hover:bg-muted pointer-coarse:min-h-11 [&::-webkit-details-marker]:hidden">
        <ChevronRightIcon className="size-3 shrink-0 text-faint transition-transform group-open:rotate-90" />
        <span className="min-w-0 truncate font-medium">{job.name}</span>
      </summary>
      {steps ? (
        steps.map(({ index, html }) => <div key={index} className="written px-(--gutter) pb-4" dangerouslySetInnerHTML={{ __html: html }} />)
      ) : (
        <p className="flex items-center gap-3 px-(--gutter) pb-3 text-xs text-muted-foreground">
          <Button size="sm" disabled={state === "reading"} onClick={open}>
            Show {bytes(job.bytes)}
          </Button>
          {state === "idle" || state === "reading" ? null : <span role="alert">{state}</span>}
        </p>
      )}
    </details>
  );
}
