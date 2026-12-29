import { useEffect, useRef, useState } from "react";
import type { Opened } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Pipeline, Run } from "@/api/types";
import { Link } from "@/components/ui/link";
import { cellOf, endOf, errorLine, type FailureGroup, jobsOf } from "@/features/runs/failures";
import { troubleOf } from "@/features/runs/trouble";
import { duration, words } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { jobHref } from "@/lib/routes";
import { lookOf } from "@/lib/states";
import { cn } from "@/lib/utils";
import { CopyButton } from "./copy-button";

/** From here on a message is body text: at the size of a heading it would push the log away. */
const LONG = 160;
/** Other jobs with the same failure that are named before the rest is only counted. */
const OTHERS = 6;

/** What went wrong with a machine, by `failure_class`. */
export const MACHINE: Record<string, string> = {
  worker_lost: "The worker was lost while the job ran.",
  lease_expired: "The worker stopped answering while the job ran.",
  reconciled: "The worker came back without the job.",
  preparation: "The job could not be set up: its checkout, image or container.",
  runtime: "The container or virtual machine failed.",
  publication: "What the job made could not be stored.",
  queue_timeout: "No worker took the job in time.",
};

/** What a job failed of when no line and no report says it. */
export function ending({ state, reason, pending, failure_class }: FailureGroup, pipeline: Pipeline | null, job?: string): string {
  if (pending) return "Reading why it failed";
  const { step } = reason ?? {};
  if (lookOf(state) === "infra") return "The worker failed, not your change.";
  if (lookOf(state) === "timed-out" || step?.outcome === "timed_out") {
    const limit = pipeline?.jobs.find(({ name }) => name === job)?.steps.find(({ id }) => id === step?.id)?.timeout_secs;
    return limit ? `Stopped after its limit of ${duration(limit * 1000).replaceAll(" ", "\u00a0")}` : "Stopped at its time limit";
  }
  if (step?.outcome === "out_of_memory") return "It used more memory than the job may have";
  if (failure_class === "artifact_missing") return "A required artifact was not made";
  if (reason) return "No test or compiler error was recognized";
  return "Nothing more is known about this failure";
}

/** Why a job failed: what was said, where in the repository, and what else failed so. The log below shows the line itself. */
export function ErrorPanel({ run, group, job, pipeline, opened }: { run: Run; group: FailureGroup; job: string; pipeline: Pipeline | null; /** Null while it is read. */ opened: Opened | null }) {
  const { reason, pending, jobs, failure_class } = group;
  const own = jobs.find(({ id }) => id === job)!;
  const trouble = lookOf(group.state) === "infra" ? troubleOf(reason?.message) : null;
  if (trouble) {
    const { title, detail, remedy, secrets } = trouble;
    return (
      <section aria-label="Why it failed" className="border-b bg-warn-tint px-(--gutter) py-3">
        <h3 className="text-lg [overflow-wrap:anywhere]">{title}</h3>
        <p className="mt-0.5 text-muted-foreground">
          {remedy}{" "}
          {secrets ? (
            <Link href={organizationHref(run.repository.tenant, "secrets", { repo: run.repository.name })} className="text-foreground underline decoration-line-strong underline-offset-3 hover:decoration-current">
              Open the secrets
            </Link>
          ) : null}
        </p>
        {detail ? <p className="mt-1.5 line-clamp-6 font-mono text-xs leading-5 whitespace-pre-wrap text-muted-foreground [font-size-adjust:ch-width_0.6] [overflow-wrap:anywhere]">{detail}</p> : null}
      </section>
    );
  }
  if (lookOf(group.state) === "infra") {
    return (
      <section aria-label="Why it failed" className="border-b bg-warn-tint px-(--gutter) py-3">
        <h3 className="text-lg">{ending(group, pipeline)}</h3>
        <p className="mt-0.5 text-muted-foreground">{(failure_class && MACHINE[failure_class]) ?? (failure_class ? `${words(failure_class)}.` : "Nothing more is known.")}</p>
        {reason?.message ? <p className="mt-1.5 line-clamp-6 font-mono text-xs leading-5 whitespace-pre-wrap text-muted-foreground [font-size-adjust:ch-width_0.6] [overflow-wrap:anywhere]">{reason.message}</p> : null}
      </section>
    );
  }
  const { step, test, path, line, values = [], hint } = reason ?? {};
  // The heading says it of a job that was stopped, and such a job did not end because of what it wrote.
  const stopped = lookOf(group.state) === "timed-out" || (step && step.outcome !== "failed");
  const how = step?.outcome === "timed_out" ? null : endOf(step ?? null);
  const found = reason && !reason.message && !stopped && opened ? errorLine(opened) : null;
  const message = reason?.message?.trim() || found || ending(group, pipeline, own.name);
  const place = path ? `${path}${line == null ? "" : `:${line}`}` : null;
  const others = jobs.filter(({ id }) => id !== job);
  const allowed = lookOf(group.state) === "allowed";
  return (
    <section aria-label="Why it failed" className={cn("border-b px-(--gutter) py-3", allowed ? "bg-warn-tint" : "border-fail-line bg-fail-tint")}>
      <div className="flex gap-x-6 gap-y-2 max-md:flex-col">
        <div className="min-w-0 flex-1">
          <p className="text-xs text-muted-foreground">
            {step ? <span className="font-medium text-foreground">{step.id}</span> : "The job"} failed{failure_class === "artifact_missing" ? " after its last step" : null}{how ? `, ${how}` : null}
            {others.length ? `, and so in ${jobsOf(group, run.jobs)}` : null}
            {allowed ? ". The pipeline allows it." : null}
          </p>
          <Message key={message} text={message} />
          {test || place ? (
            <p className="mt-1 flex flex-wrap gap-x-4 font-mono text-xs [font-size-adjust:ch-width_0.6] [overflow-wrap:anywhere]">
              {place ? <span>{place}</span> : null}
              {test ? <span className="text-muted-foreground">{test}</span> : null}
            </p>
          ) : null}
          {values.length ? <Values values={values} /> : null}
          {found ? <p className="mt-1 text-xs text-muted-foreground">Found in the log. No test or compiler format was recognized.</p> : null}
          {hint ? <p className="mt-2 max-w-[80ch] text-pretty [overflow-wrap:anywhere]">{hint}</p> : null}
        </div>
        {own.attempt && !pending ? (
          <div className="flex shrink-0 gap-2 self-start">
            <CopyButton size="sm" text={[place, message, ...values.map(({ label, value }) => `${label}: ${value}`)].filter(Boolean).join("\n")}>
              Copy
            </CopyButton>
            <CopyButton size="sm" text={() => evidence(own.attempt!)}>
              Copy for an agent
            </CopyButton>
          </div>
        ) : null}
      </div>
      {others.length ? (
        <ul aria-label="Where else it failed" className="mt-2 flex flex-wrap gap-1.5 text-xs max-md:hidden">
          {others.slice(0, OTHERS).map(({ id, name }) => (
            <li key={id} className="max-w-full">
              <Link href={jobHref(run.id, id)} title={name} className="flex h-6 items-center rounded-md bg-background px-2 text-muted-foreground transition-colors hover:text-foreground pointer-coarse:h-8">
                <span className="truncate">{cellOf(name).values ?? name}</span>
              </Link>
            </li>
          ))}
          {others.length > OTHERS ? <li className="self-center text-muted-foreground">and {others.length - OTHERS} more</li> : null}
        </ul>
      ) : null}
    </section>
  );
}

async function evidence(attempt: string): Promise<string> {
  const read = await get<unknown>(`/api/v1/attempts/${attempt}/evidence`);
  if (!read.ok) throw new Error(read.error.message);
  return JSON.stringify(read.value, null, 2);
}

/** A few lines of a message, and all of it on demand. */
function Message({ text }: { text: string }) {
  const [all, setAll] = useState(false);
  const [cut, setCut] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (box.current) setCut(box.current.scrollHeight > box.current.clientHeight + 1);
  }, []);
  const first = text.split("\n", 1)[0]!;
  const rest = text.slice(first.length + 1);
  return (
    <>
      {/* The first line says it. What follows are its circumstances, in the tool's own layout. */}
      <div ref={box} className={cn("mt-0.5 max-w-[110ch] [overflow-wrap:anywhere]", all ? "max-h-[40vh] overflow-auto" : "line-clamp-4 max-md:line-clamp-3")}>
        <h3 className={cn("[text-wrap:pretty]", first.length > LONG ? "text-sm font-medium" : "text-lg")}>{first}</h3>
        {rest ? <p className="mt-0.5 font-mono text-xs leading-5 whitespace-pre-wrap text-muted-foreground [font-size-adjust:ch-width_0.6]">{rest}</p> : null}
      </div>
      {cut ? (
        <button type="button" className="mt-1 text-xs text-muted-foreground underline underline-offset-3 hover:text-foreground" onClick={() => setAll(!all)}>
          {all ? "Show less" : "Show all"}
        </button>
      ) : null}
    </>
  );
}

function Values({ values }: { values: { label: string; value: string }[] }) {
  return (
    <dl className="mt-1 flex max-h-24 flex-wrap gap-x-6 gap-y-0.5 overflow-auto font-mono text-xs [font-size-adjust:ch-width_0.6]">
      {values.map(({ label, value }, i) => (
        <div key={i} className="flex min-w-0 gap-2">
          <dt className="shrink-0 text-muted-foreground">{label}</dt>
          <dd className="min-w-0 font-medium whitespace-pre-wrap [overflow-wrap:anywhere]">{value || <span className="font-sans font-normal text-faint">empty</span>}</dd>
        </div>
      ))}
    </dl>
  );
}
