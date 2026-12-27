import { type ReactNode, useState } from "react";
import type { RunDetails } from "@/api/aggregate";
import type { Run, RunSummary } from "@/api/types";
import { Ago } from "@/components/time/elapsed";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { count, refName, shortSha } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { isFailure } from "@/lib/states";

/** What other runs say about a failure: whether the test is known to flake, and since when it fails. */
export function FailureContext({ run, test, details, unread }: { run: Run; test: string | null; details: RunDetails | null; /** The details could not be read. */ unread: boolean }) {
  // What comes after the page has the place that was kept for it: the jobs begin below.
  const [late] = useState(details === null);
  const flaky = details && test ? flakiness(details, test) : unread ? UNREAD : null;
  const since = details ? sinceWhen(run, details) : unread ? [UNREAD] : [];
  const waiting = !details && !unread;
  return (
    <div className="grid gap-x-8 gap-y-4 border-b px-(--gutter) py-4 text-xs empty:hidden md:grid-cols-2">
      {test ? (
        <Slot kept={late} title="Is it flaky?" waiting={waiting}>
          {flaky}
        </Slot>
      ) : null}
      <Slot kept={late} title="Since when" waiting={waiting}>
        {since.length
          ? since.map((said, i) => (
              <span key={i} className="block">
                {said}
              </span>
            ))
          : null}
      </Slot>
    </div>
  );
}

const UNREAD = "This could not be read.";

function Slot({ title, kept, waiting, children }: { title: string; kept: boolean; waiting: boolean; children: ReactNode }) {
  if (!children && !waiting && !kept) return null;
  return (
    <div className={kept ? "min-h-14.5" : ""}>
      {children || waiting ? <h3 className="font-medium">{title}</h3> : null}
      {children ? <p className="mt-1 text-muted-foreground">{children}</p> : null}
      {waiting ? (
        <div className="mt-1 flex h-9 flex-col justify-around py-1">
          <Skeleton className="h-2 w-4/5" />
          <Skeleton className="h-2 w-3/5" />
        </div>
      ) : null}
    </div>
  );
}

function flakiness({ flaky }: RunDetails, test: string): ReactNode {
  if (!flaky) return null;
  if (!flaky.ok) return "The flaky tests could not be read.";
  const { window, tests, truncated } = flaky.value;
  const known = tests.find(({ name }) => name === test);
  if (known) return `Sometimes. On ${known.flakes} of ${count(known.commits, "commit")} in the last ${window.days} days it failed and then passed.`;
  return window.rows && !truncated ? `Not that we know. It is none of the flaky tests of the last ${window.days} days.` : null;
}

const To = ({ run, children }: { run: RunSummary; children: ReactNode }) => (
  <Link href={runHref(run.id)} className="text-foreground underline decoration-muted-foreground/50 underline-offset-3 hover:decoration-foreground">
    {children}
  </Link>
);

function sinceWhen(run: Run, { recent, passed }: RunDetails): ReactNode[] {
  const said: ReactNode[] = [];
  const of = run.pr === null ? "branch" : "pull request";
  if (recent.ok && (run.pr !== null || run.ref !== null)) {
    const own = recent.value.runs.filter(({ id, state, pr }) => id !== run.id && (pr === run.pr) && (state === "passed" || isFailure(state)));
    const newer = own.find(({ created_ms, state }) => created_ms > run.created_ms && state === "passed");
    const older = own.filter(({ created_ms }) => created_ms < run.created_ms);
    const first = older.findIndex(({ state }) => state === "passed");
    const before = first < 0 ? older.length : first;
    if (newer) said.push(<>A newer run <To run={newer}>passed</To> <Ago ms={newer.created_ms} />.</>);
    if (before) said.push(before === 1 ? `The run before it failed too.` : `The ${before} runs before it failed too.`);
    if (first >= 0) said.push(before ? <>The last to pass <To run={older[first]!}>ran</To> <Ago ms={older[first]!.created_ms} />.</> : <>The run before it <To run={older[first]!}>passed</To> <Ago ms={older[first]!.created_ms} />.</>);
    else if (!before && recent.value.next === null) said.push(`This is the first run of this ${of}.`);
  }
  if (run.pr !== null && run.ref !== null && passed?.ok) {
    // Runs of pull requests into the branch are listed under it too, and say nothing about it.
    const main = passed.value.runs.find(({ pr }) => pr === null);
    if (main) said.push(<><span className="font-mono">{refName(run.ref)}</span> last <To run={main}>passed</To> at <span className="font-mono">{shortSha(main.sha)}</span>, <Ago ms={main.created_ms} />.</>);
  }
  return said;
}
