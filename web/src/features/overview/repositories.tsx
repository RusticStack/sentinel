import type { RepositoriesSummary, RepositorySummary } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { passedOf, Stems, StepLine } from "@/components/time/stems";
import { Ago } from "@/components/time/elapsed";
import { Link } from "@/components/ui/link";
import { clock, count, percent } from "@/lib/format";
import { ALL_REPOSITORIES, repositoryHref } from "@/lib/routes";
import { stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { by } from "./by";
import { isSlower } from "./needs";

/** The runs stand beside the name on any width. What is left over goes to the end, where every list says when. */
const COLUMNS = "lg:grid-cols-[14px_minmax(0,12.5rem)_minmax(0,1fr)_3.25rem_7.5rem_4rem_3.25rem] xl:grid-cols-[14px_minmax(0,14rem)_minmax(0,22rem)_3.25rem_7.5rem_4rem_3.25rem_minmax(6.5rem,1fr)]";

/** How the default branch of each does, and whether it is getting slower. */
export function Repositories({ of: { repositories, total }, alone }: { of: RepositoriesSummary; /** The page is about them, and has said so. */ alone?: boolean }) {
  const names = repositories.map(({ repository }) => repository.name);
  return (
    <section aria-label="Repositories" className={alone ? "" : "-mt-px border-t"}>
      <div className={cn("flex min-h-10 items-center justify-between gap-4 px-(--gutter)", alone && total <= repositories.length && "hidden")}>
        {alone ? null : <h2 className="text-sm font-medium">Repositories</h2>}
        {total > repositories.length && alone ? (
          <p className="text-xs text-muted-foreground">The {repositories.length} last used of {total.toLocaleString("en")}. Jump to finds the others.</p>
        ) : total > repositories.length ? (
          <Link href={ALL_REPOSITORIES} className="text-xs text-muted-foreground hover:text-foreground hover:underline">
            All {total.toLocaleString("en")}
          </Link>
        ) : null}
      </div>
      <div aria-hidden="true" className={cn("grid h-7 items-center gap-x-4 bg-well px-(--gutter) text-2xs text-faint max-lg:hidden", alone ? "border-b -mb-px" : "border-t", COLUMNS)}>
        <span className="col-start-2">Default branch</span>
        <span className="flex justify-between">
          <span>60 runs ago</span>
          <span>Now</span>
        </span>
        <span className="text-right">Usual</span>
        <span>14 days</span>
        <span className="text-right">Change</span>
        <span className="text-right">Passed</span>
        <span className="text-right max-xl:hidden">Last run</span>
      </div>
      <ul className="pb-4">
        {repositories.map((each) => (
          <Row key={each.id} of={each} twice={names.filter((name) => name === each.repository.name).length > 1} />
        ))}
      </ul>
    </section>
  );
}

function Row({ of, twice }: { of: RepositorySummary; /** Another organization has one of this name. */ twice: boolean }) {
  const { repository, branch, state, usual_ms, change_ms, results, days, last_run_ms } = of;
  const full = `${repository.tenant}/${repository.name}`;
  const passed = passedOf(results);
  const slower = isSlower(of);
  return (
    <li className="border-t last:border-b hover:bg-muted">
      <Link href={repositoryHref(of.id)} title={full} className={cn("grid grid-cols-[14px_minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 px-(--gutter) py-2.5 focus-visible:outline-offset-[-2px] lg:h-11 lg:gap-x-4 lg:py-0", COLUMNS)}>
        {state ? <StateGlyph state={state} label={stateLabel(state)} /> : <span className="mx-auto size-1 rounded-full bg-trace-dim" />}
        <span className="flex min-w-0 items-baseline gap-1.5">
          <span className="shrink truncate font-medium">{twice ? full : repository.name}</span>
          {branch ? <span className="min-w-0 shrink-[9] truncate text-xs text-faint">{branch}</span> : null}
        </span>
        {results.length ? <Stems results={results} className="max-lg:order-last max-lg:col-span-3" /> : <span className="text-xs text-faint max-lg:order-last max-lg:col-span-3 max-lg:pl-6.5">No finished run yet</span>}
        <span className="text-right text-xs">
          <span className="sr-only">usually </span>
          {usual_ms === null ? <span className="text-faint">—</span> : clock(usual_ms)}
          {/* Where there is no column for it, and only when it says something. */}
          {slower ? <span className="ml-2 text-warn lg:hidden">{by(change_ms!)}</span> : null}
        </span>
        <StepLine days={days} slower={slower} className="max-lg:hidden" />
        <span className={cn("text-right text-xs max-lg:hidden", slower ? "text-warn" : "text-faint")}>{change_ms === null ? "—" : by(change_ms)}</span>
        <span className="text-right text-xs text-faint max-lg:hidden">{passed === null ? "—" : percent(passed)}</span>
        <span className="truncate text-right text-xs text-muted-foreground max-xl:hidden">{last_run_ms === null ? "—" : <Ago ms={last_run_ms} />}</span>
      </Link>
    </li>
  );
}
