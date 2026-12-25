import { Link } from "@/ui/link";
import type { RunDetails } from "@/api/aggregate";
import type { Diagnostic, Failure } from "@/api/types";
import { count, words } from "@/lib/format";
import { logHref } from "@/lib/routes";
import { plain } from "@/features/logs/ansi";
import { Load } from "@/ui/load";

const MESSAGE_CHARS = 600;

/** Why each failed job failed, from the controller's own bounded account of it. */
export function Failures({
  run,
  failures,
  omitted,
  onRetry,
}: {
  run: string;
  failures: RunDetails["failures"];
  omitted: number;
  onRetry: () => void;
}) {
  if (!failures.length) return null;
  return (
    <section aria-label="Failures" className="space-y-4">
      {failures.map(({ job, name, attempt, failure }) => (
        <article key={job} aria-labelledby={`why-${job}`} className="rounded-panel border border-fail">
          <h2 id={`why-${job}`} className="rounded-t-panel bg-fail-wash px-4 py-2.5 text-lead">
            Why {name} failed
          </h2>
          <div className="space-y-4 p-4">
            <Load of={failure} what="the failure summary" onRetry={onRetry}>
              {(value) => <Account run={run} attempt={attempt} failure={value} />}
            </Load>
          </div>
        </article>
      ))}
      {omitted ? <p className="text-quiet">{count(omitted, "more failed job is", "more failed jobs are")} not summed up here. Their logs are in the list of jobs.</p> : null}
    </section>
  );
}

function Account({ run, attempt, failure }: { run: string; attempt: string; failure: Failure }) {
  const { failed_step: step, tail } = failure;
  const diagnostics = failure.reports.flatMap(({ report }) => report.diagnostics);
  const first = tail.frames[0];
  const last = tail.frames.at(-1);
  const text = plain(tail.frames.map((frame) => (frame.binary ? `[${frame.bytes} bytes of binary output]\n` : (frame.text ?? ""))).join("")).trimEnd();
  return (
    <>
      {step ? (
        <p>
          Step <strong>{step.id}</strong> {step.outcome === "failed" ? "failed" : `ended: ${words(step.outcome)}`}
          {step.exit_code !== null ? ` with exit code ${step.exit_code}` : null}
          {step.signal !== null ? ` (signal ${step.signal})` : null}.
        </p>
      ) : null}
      {diagnostics.length ? (
        <ul className="space-y-3">
          {diagnostics.map((diagnostic, i) => (
            <Finding key={i} diagnostic={diagnostic} run={run} attempt={attempt} />
          ))}
        </ul>
      ) : null}
      {first && last ? (
        <div>
          <div className="mb-1 flex flex-wrap items-baseline justify-between gap-x-4">
            <h3 className="font-semibold">Last output</h3>
            <Link href={logHref(run, attempt, { seq: last.sequence })} className="underline">
              Open in the log
            </Link>
          </div>
          <pre
            tabIndex={0}
            role="region"
            aria-label="Last output"
            className="max-h-72 overflow-auto rounded-panel bg-surface p-3 font-mono text-[0.75rem] leading-[1.125rem] break-words whitespace-pre-wrap"
          >
            {text}
          </pre>
        </div>
      ) : null}
      {!step && !diagnostics.length && !first ? (
        <p>
          The job left no failed step, no report and no output.{" "}
          <Link href={logHref(run, attempt)} className="underline">
            Open its log
          </Link>
        </p>
      ) : null}
      {failure.truncated || !failure.log_complete ? (
        <p className="text-small text-quiet">
          {failure.log_complete ? null : "The log is incomplete or still arriving, so this summary may be too. "}
          {failure.truncated ? "This is a shortened summary. The log has everything." : null}
          {failure.omitted_diagnostics ? ` ${count(failure.omitted_diagnostics, "finding is", "findings are")} left out.` : null}
        </p>
      ) : null}
    </>
  );
}

function Finding({ diagnostic, run, attempt }: { diagnostic: Diagnostic; run: string; attempt: string }) {
  const { source, test, message, evidence, severity } = diagnostic;
  const at = evidence?.[0]?.start.sequence;
  const where = source ? `${source.path}${source.line ? `:${source.line}` : ""}` : test?.name;
  return (
    <li>
      <p className="flex flex-wrap items-baseline gap-x-3">
        <span className={severity === "warning" ? "font-semibold text-warn" : "font-semibold text-fail"}>{words(severity)}</span>
        {where ? <code className="min-w-0 font-mono text-small break-all">{where}</code> : null}
        {at !== undefined ? (
          <Link href={logHref(run, attempt, { seq: at })} className="underline">
            Show in the log
          </Link>
        ) : null}
      </p>
      <p className="mt-0.5 font-mono text-small break-words whitespace-pre-wrap">{message.length > MESSAGE_CHARS ? `${message.slice(0, MESSAGE_CHARS)}…` : message}</p>
    </li>
  );
}
