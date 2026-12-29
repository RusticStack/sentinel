import type { CSSProperties, ReactNode } from "react";
import type { RepositoriesSummary, RepositorySummary } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { passedOf, Stems } from "@/components/time/stems";
import { Ago } from "@/components/time/elapsed";
import { Link } from "@/components/ui/link";
import { clock, percent } from "@/lib/format";
import { ALL_REPOSITORIES, repositoryHref } from "@/lib/routes";
import { insteadWords, standsWords, stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { by } from "./by";
import { isSlower } from "./needs";

/** Which columns say something about any of the rows. One that is empty for all of them is not there. */
interface Shown {
  usual: boolean;
  change: boolean;
}
const shownOf = (of: RepositorySummary[]): Shown => ({ usual: of.some(({ usual_ms }) => usual_ms !== null), change: of.some(({ change_ms }) => change_ms !== null) });

/** By the room the list has, not the window: beside the runs it has less than under them. */
const GRID = "grid items-center gap-x-3 px-(--gutter) @xl:grid-cols-(--some) @xl:gap-x-4 @4xl:grid-cols-(--all) @min-[100rem]:pr-[calc(100%-96rem)]";

/** What the rows and their heads stand in. */
export function RepositoryRows({ of, children }: { /** All of them, also of other parts. */ of: RepositorySummary[]; children: (shown: Shown) => ReactNode }) {
  const shown = shownOf(of);
  const pace = `${shown.usual ? " 3.25rem" : ""}${shown.change ? " 3.75rem" : ""}`;
  return (
    <div className="@container" style={{ "--some": `14px minmax(0,1fr) 10rem${pace}`, "--all": `14px minmax(0,20rem) minmax(8rem,1fr) 3rem${pace} 6.5rem` } as CSSProperties}>
      <div aria-hidden="true" className={cn(GRID, "h-7 border-t bg-well text-2xs text-faint @max-xl:hidden")}>
        <span className="col-start-2">Default branch</span>
        <span className="flex justify-between">
          <span>60 runs ago</span>
          <span>Now</span>
        </span>
        <span className="text-right @max-4xl:hidden">Passed</span>
        {shown.usual ? <span className="text-right">Usual</span> : null}
        {shown.change ? <span className="text-right">Change</span> : null}
        <span className="text-right @max-4xl:hidden">Last run</span>
      </div>
      {children(shown)}
    </div>
  );
}

/** How the default branch of each does, and whether it is getting slower. */
export function Repositories({ of: { repositories, total } }: { of: RepositoriesSummary }) {
  const mixed = repositories.some(({ repository }) => repository.tenant !== repositories[0]!.repository.tenant);
  return (
    <section aria-label="Repositories">
      <div className="flex min-h-10 items-center justify-between gap-4 px-(--gutter)">
        <h2 className="text-sm font-medium">Repositories</h2>
        {total > repositories.length ? (
          <Link href={ALL_REPOSITORIES} className="text-xs text-muted-foreground hover:text-foreground hover:underline">
            All {total.toLocaleString("en")}
          </Link>
        ) : null}
      </div>
      <RepositoryRows of={repositories}>
        {(shown) => (
          <ul className="pb-4">
            <Rows of={repositories} mixed={mixed} shown={shown} />
          </ul>
        )}
      </RepositoryRows>
    </section>
  );
}

export const Rows = ({ of, mixed, shown }: { of: RepositorySummary[]; /** Of several organizations, so each says whose it is. */ mixed: boolean; shown: Shown }) => of.map((each) => <Row key={each.id} of={each} mixed={mixed} shown={shown} />);

function Row({ of, mixed, shown }: { of: RepositorySummary; mixed: boolean; shown: Shown }) {
  const { repository, branch, state, instead, by: decides, usual_ms, change_ms, results, last_run_ms } = of;
  const full = `${repository.tenant}/${repository.name}`;
  // Without a mark of its own it says in words which branch it speaks of.
  const how = branch && state ? standsWords(state, decides) : "";
  const about = branch ? `${branch}${how}` : instead ? insteadWords(instead, decides) : null;
  const long = instead || how;
  const passed = passedOf(results);
  const slower = isSlower(of);
  return (
    // Drawn when it comes near the window, as high as it is where the list is wide; elsewhere the browser learns the height.
    <li className="border-t [contain-intrinsic-height:auto_2.75rem] [content-visibility:auto] last:border-b hover:bg-muted">
      <Link href={repositoryHref(of.id)} title={about ? `${full}, ${about}` : full} className={cn(GRID, "grid-cols-[14px_minmax(0,1fr)_auto] gap-y-1.5 py-2.5 focus-visible:outline-offset-[-2px] @xl:h-11 @xl:py-0")}>
        {state ? <StateGlyph state={state} label={stateLabel(state)} /> : <span className="mx-auto size-1 rounded-full bg-trace-dim" />}
        {/* A branch that does not fit beside the name goes to a second line, which nobody sees: a letter of it says nothing. What stands instead of one, or says more of it, has a line of its own. */}
        <span className={cn("flex min-w-0 leading-5", long ? "flex-col" : "h-5 flex-wrap items-baseline gap-x-1.5 overflow-hidden")}>
          <span className="max-w-full truncate font-medium">
            {mixed ? <span className="font-normal text-muted-foreground">{repository.tenant}/</span> : null}
            {repository.name}
          </span>
          {about ? <span className={cn("max-w-full text-xs text-faint", long ? "line-clamp-3 leading-4 wrap-anywhere @xl:line-clamp-1" : "truncate")}>{about}</span> : null}
        </span>
        {results.length ? <Stems results={results} className="@max-xl:order-last @max-xl:col-span-3" /> : <span className="text-xs text-faint @max-xl:order-last @max-xl:col-span-3 @max-xl:pl-6.5">No finished run yet</span>}
        <span className="text-right text-xs text-faint @max-4xl:hidden">{passed === null ? null : percent(passed)}</span>
        <span className={cn("text-right text-xs", !shown.usual && "@xl:hidden")}>
          {usual_ms === null ? null : (
            <>
              <span className="sr-only">usually </span>
              {clock(usual_ms)}
            </>
          )}
          {/* Where there is no column for it, and only when it says something. */}
          {slower ? <span className="ml-2 text-warn @xl:hidden">{by(change_ms!)}</span> : null}
        </span>
        {shown.change ? <span className={cn("text-right text-xs @max-xl:hidden", slower ? "text-warn" : "text-faint")}>{change_ms === null ? null : by(change_ms)}</span> : null}
        <span className="truncate text-right text-xs text-muted-foreground @max-4xl:hidden">{last_run_ms === null ? null : <Ago ms={last_run_ms} />}</span>
      </Link>
    </li>
  );
}
