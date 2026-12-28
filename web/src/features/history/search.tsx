import type { RepositoryMatches } from "@/api/work";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Input } from "@/components/ui/input";
import { searchLogsHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import type { Where } from "@/server/history";
import { repositoryPath } from "@/server/organizations";
import { Filters, WindowSelect } from "./frame";
import { searchPath } from "./matches";
import { Results } from "./results";

export const WINDOWS = ["5", "10", "20", "50", "100"];

/** Where was this text printed? */
export async function Search({ where, runs, q, tooLong }: { where: Where; runs: string; q: string; tooLong: boolean }) {
  const repository = repositoryPath(where.tenant, where.name);
  const found = q ? await required(await read<RepositoryMatches>(searchPath(repository, q, runs, null))) : null;
  const filters = (
    <Filters action={searchLogsHref()} repo={where.repo} submit="Search">
      <WindowSelect name="runs" label="In how many runs" value={runs} options={WINDOWS} of="run" />
      <Input key={q} name="q" type="search" aria-label="Text" placeholder="Text, exactly as it was printed" required defaultValue={q} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={256} className="flex-1! min-w-48 max-w-96 font-mono" />
    </Filters>
  );
  if (found?.ok) return <Results key={`${where.repo} ${runs} ${q}`} repository={repository} q={q} runs={runs} first={found.value} filters={filters} />;
  return (
    <>
      <PageHead title={found ? "The logs could not be searched" : "Search the logs of the newest runs"} facts={found ? null : tooLong ? <span className="text-fail">Use at most 256 bytes of text.</span> : "Such as an error message. Upper and lower case count, and only the newest attempt of each job is searched."} />
      {filters}
      {found && !found.ok ? <Problem fault={found.error} what="the search results" /> : <div className="border-t" />}
    </>
  );
}
