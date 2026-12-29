import type { RepositoryMatches } from "@/api/work";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { searchLogsHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import type { Where } from "@/server/history";
import { repositoryPath } from "@/server/organizations";
import { Filters, WindowSelect } from "./frame";
import { searchPath } from "./matches";
import { Results } from "./results";
import { SearchText } from "./search-text";

export const WINDOWS = ["5", "10", "20", "50", "100"];

/** Where was this text printed? */
export async function Search({ where, runs, q, tooLong }: { where: Where; runs: string; q: string; tooLong: boolean }) {
  const repository = repositoryPath(where.tenant, where.name);
  const found = q ? await required(await read<RepositoryMatches>(searchPath(repository, q, runs, null))) : null;
  const filters = (
    <Filters action={searchLogsHref()} repo={where.repo} submit="Search">
      <WindowSelect name="runs" label="In how many runs" value={runs} options={WINDOWS} of="run" />
      <SearchText q={q} />
    </Filters>
  );
  if (found && !found.ok) {
    return (
      <Results of="" filters={filters} head={<PageHead title="The logs could not be searched" />}>
        <Problem fault={found.error} what="the search results" />
      </Results>
    );
  }
  if (found) return <Results of={`${where.repo} ${runs} ${q}`} filters={filters} search={{ repository, q, runs, first: found.value }} />;
  return <Results of="" filters={filters} head={<PageHead title="Search the logs of the newest runs" facts={tooLong ? <span className="text-fail">Use at most 256 bytes of text.</span> : "Such as an error message. Upper and lower case count, and only the newest attempt of each job is searched."} />} />;
}
