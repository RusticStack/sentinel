import type { RepositoriesSummary, RepositorySummary, RunPage, RunSummary } from "@/api/types";
import { Problem } from "@/components/page/load";
import { StateGlyph, StateWord } from "@/components/state";
import { Stems, StepLine } from "@/components/time/stems";
import { Ago } from "@/components/time/elapsed";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { by } from "@/features/overview/by";
import { isSlower } from "@/features/overview/needs";
import { titleOf } from "@/features/runs/names";
import { duration } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { isOver } from "@/lib/states";
import { read } from "@/server/controller";

const PLACE = "flex min-h-14 flex-col justify-center border-t px-(--gutter) py-2.5";

export const HealthSkeleton = () => (
  <div role="status" className={PLACE}>
    <span className="sr-only">Reading how the default branch does</span>
    <Skeleton className="h-3.5 w-80 max-w-full" />
  </div>
);

/** Whether the default branch is well, before anything else about the repository. */
export async function Health({ slug, name }: { slug: string; name: string }) {
  const summaries = await read<RepositoriesSummary>(`/api/v1/repositories/summary?limit=100&tenant=${encodeURIComponent(slug)}`);
  if (!summaries.ok) return <Problem fault={summaries.error} what="how the default branch does" />;
  // It holds the hundred that ran last, so one that is not in it says nothing about itself here.
  const summary = summaries.value.repositories.find(({ repository }) => repository.tenant === slug && repository.name === name) ?? null;
  const branch = summary?.branch ?? null;
  const runs = await read<RunPage>(`/api/v1/runs?${new URLSearchParams({ repository: `${slug}/${name}`, limit: "20", ...(branch ? { branch } : null) })}`);
  if (!runs.ok) return <Problem fault={runs.error} what="its last run" />;
  // `branch` also names the pull requests into it, and those say nothing about how it does.
  const own = runs.value.runs.filter(({ pr }) => pr === null);
  const last = own[0];
  if (!last) {
    return (
      <div className={PLACE}>
        <p className="text-muted-foreground">{runs.value.runs.length ? `No run of ${branch ?? "the default branch"} of late, only of pull requests.` : `Nothing has run${branch ? ` on ${branch}` : ""} yet.`}</p>
      </div>
    );
  }
  const verdict = isOver(last.state) ? null : own.find(({ state }) => isOver(state));
  return (
    <section aria-label={`How ${branch ?? "it"} does`} className={`${PLACE} gap-y-2.5 lg:flex-row lg:items-center lg:justify-between lg:gap-x-8`}>
      <div className="min-w-0 lg:flex-1">
        <Last run={last} branch={branch} />
        {verdict ? (
          <p className="mt-0.5 truncate pl-6.5 text-xs text-muted-foreground">
            Before it: <StateWord state={verdict.state} />,{" "}
            <Link href={runHref(verdict.id)} className="hover:text-foreground hover:underline">
              {titleOf(verdict)}
            </Link>
          </p>
        ) : null}
      </div>
      {summary?.results.length ? <Pace of={summary} /> : null}
    </section>
  );
}

const Last = ({ run, branch }: { run: RunSummary; branch: string | null }) => (
  <p className="flex min-w-0 items-center gap-2.5">
    <StateGlyph state={run.state} size={16} />
    <StateWord state={run.state} className="shrink-0" />
    <Link href={runHref(run.id)} title={titleOf(run)} className="-my-1 min-w-0 truncate py-1 font-medium decoration-line-strong hover:underline">
      {titleOf(run)}
    </Link>
    <span className="shrink-0 text-xs text-faint">
      {branch ? <span className="max-sm:hidden">{branch}, </span> : null}
      <Ago ms={run.finished_ms ?? run.created_ms} />
    </span>
  </p>
);

/** Its last runs, its usual time, and where that is going. */
function Pace({ of }: { of: RepositorySummary }) {
  const { results, days, usual_ms, change_ms } = of;
  const slower = isSlower(of);
  return (
    <div className="grid shrink-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-6 gap-y-2 sm:grid-cols-[minmax(0,15rem)_6rem_auto] lg:grid-cols-[15rem_6rem_auto]">
      <Stems results={results} />
      <StepLine days={days} slower={slower} className="max-sm:hidden" />
      <p className="text-xs whitespace-nowrap">
        {usual_ms === null ? <span className="text-muted-foreground">Usual time not known yet</span> : <>usually {duration(usual_ms)}</>}
        {change_ms === null || Math.abs(change_ms) < 1000 ? null : <span className={`block ${slower ? "text-warn" : "text-faint"}`}>{by(change_ms)} on the week before</span>}
      </p>
    </div>
  );
}
