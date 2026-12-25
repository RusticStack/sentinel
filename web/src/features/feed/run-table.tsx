import { Link } from "@/ui/link";
import type { RunSummary } from "@/api/types";
import { refName, shortSha, words } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { stateLabel } from "@/lib/states";
import { StateMark } from "@/ui/state";
import { Ago } from "@/ui/time";
import { Opening } from "./opening";

export const sourceText = ({ ref, pr }: { ref: string | null; pr: number | null }) =>
  pr !== null ? `Pull request #${pr}` : ref !== null ? refName(ref) : "Unknown branch";

/** `single`: every run is of one repository, so the rows lead with the branch. */
export function RunTable({ runs, caption, single = false }: { runs: RunSummary[]; caption: string; single?: boolean }) {
  return (
    <table className="mt-4 w-full border-collapse text-left">
      <caption className="sr-only">{caption}</caption>
      <thead className="text-small text-quiet">
        <tr className="border-b border-edge">
          <th scope="col" className="w-px py-1.5 pr-4 font-semibold">State</th>
          {single ? null : <th scope="col" className="py-1.5 pr-4 font-semibold">Repository</th>}
          <th scope="col" className={`py-1.5 pr-4 font-semibold ${single ? "" : "max-md:hidden"}`}>Branch</th>
          <th scope="col" className="hidden w-px py-1.5 pr-4 font-semibold sm:table-cell">Commit</th>
          <th scope="col" className="hidden w-px py-1.5 pr-4 font-semibold md:table-cell">Trigger</th>
          <th scope="col" className="w-px py-1.5 text-right font-semibold">Started</th>
        </tr>
      </thead>
      <tbody>
        {runs.map((run) => {
          const source = sourceText(run);
          return (
            <tr key={run.id} className="relative border-b border-line hover:bg-surface has-focus-visible:bg-surface">
              <td className="py-1.75 pr-4 align-top">
                <span className="inline-flex h-[1.40625rem] items-center gap-1.5">
                  <StateMark state={run.state} />
                  <span className="whitespace-nowrap max-sm:sr-only">{stateLabel(run.state)}</span>
                </span>
              </td>
              <td className="py-1.75 pr-4 align-top">
                {/* The link's box is the whole row, so the row is one large target with one tab stop. */}
                <Link href={runHref(run.id)} className="font-semibold break-words after:absolute after:inset-0">
                  {single ? source : `${run.repository.tenant}/${run.repository.name}`}
                  <Opening />
                </Link>
                {run.subject ? (
                  <span className="block text-small break-words text-quiet">
                    {run.subject}
                    {run.author ? `, by ${run.author}` : ""}
                  </span>
                ) : null}
                {single ? null : <span className="block text-small break-words text-quiet md:hidden">{source}</span>}
                <span className="block font-mono text-small text-quiet sm:hidden">{shortSha(run.sha)}</span>
              </td>
              {single ? null : <td className="py-1.75 pr-4 align-top break-words max-md:hidden">{source}</td>}
              <td className="hidden py-1.75 pr-4 align-top font-mono text-small leading-[1.40625rem] sm:table-cell">{shortSha(run.sha)}</td>
              <td className="hidden py-1.75 pr-4 align-top whitespace-nowrap md:table-cell">{run.trigger ? words(run.trigger) : "unknown"}</td>
              <td className="py-1.75 text-right align-top whitespace-nowrap">
                <Ago ms={run.created_ms} />
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
