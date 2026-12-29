import type { RepositorySummary } from "@/api/types";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { type Column, DataTable } from "@/components/table/data-table";
import { StepLine } from "@/components/time/stems";
import { Link } from "@/components/ui/link";
import { isSlower } from "@/features/overview/needs";
import { count, duration, NONE, percent } from "@/lib/format";
import { capital } from "@/lib/in-words";
import { durationsHref, failuresHref } from "@/lib/places";
import { summaryOf } from "@/server/history";
import { NoRepository } from "./frame";
import { repositoriesSentence } from "./words";

const MOST = 100;
const nameOf = ({ repository }: RepositorySummary) => `${repository.tenant}/${repository.name}`;

const COLUMNS: Column<RepositorySummary>[] = [
  { head: "Repository", width: "3xl:w-[28rem]", cell: (of) => <Link href={durationsHref({ repo: nameOf(of) })} title={nameOf(of)} className="block truncate hover:underline">{nameOf(of)}</Link> },
  { head: "A run takes", width: "w-32", align: "end", phone: "side", cell: ({ usual_ms }) => (usual_ms === null ? <span className="text-faint" title="Too few runs passed">{NONE}</span> : duration(usual_ms)) },
  {
    head: "Than the week before",
    width: "w-48",
    align: "end",
    cell: (of) => {
      if (of.change_ms === null) return null;
      const by = Math.abs(of.change_ms);
      if (isSlower(of)) return <span className="text-warn">{duration(by)} longer</span>;
      return isSlower({ ...of, usual_ms: of.usual_ms! + by, change_ms: by }) ? `${duration(by)} shorter` : <span className="text-faint">About the same</span>;
    },
  },
  { head: "Median of each day", width: "w-48 3xl:w-auto", priority: 2, phone: "off", cell: (of) => <StepLine days={of.days} slower={isSlower(of)} /> },
  {
    head: "Passed in two weeks",
    width: "w-44",
    align: "end",
    priority: 3,
    cell: (of) => {
      const [passed, failed] = [of.days.reduce((sum, day) => sum + day.passed, 0), of.days.reduce((sum, day) => sum + day.failed, 0)];
      if (!passed && !failed) return null;
      return (
        <Link href={failuresHref({ repo: nameOf(of) })} className="inline-flex min-h-6 items-center hover:text-foreground hover:underline">
          {`${percent(passed / (passed + failed))} of ${(passed + failed).toLocaleString("en")}`}
        </Link>
      );
    },
  },
];

/** Before a repository is chosen: which of them is worth a look. */
export async function Repositories() {
  const answer = await summaryOf(MOST);
  if (!answer.ok) {
    return (
      <>
        <PageHead title="The repositories could not be read" />
        <Problem fault={answer.error} what="the repositories" />
      </>
    );
  }
  const { repositories, total } = answer.value;
  if (!total) return <NoRepository />;
  const slower = repositories.filter(isSlower).sort((a, b) => b.change_ms! / b.usual_ms! - a.change_ms! / a.usual_ms!);
  return (
    <>
      <PageHead title={capital(repositoriesSentence(repositories, total, slower))} facts={`From when a run was queued until its last job ended, on each repository's default branch${repositories.some(({ branch, results }) => !branch && results.length) ? ", or on every branch where that is not known" : ""}. Open one to see which job it is.`} />
      <DataTable label="Repositories, slower ones first" columns={COLUMNS} rowKey={({ id }) => id} groups={[{ key: "all", rows: [...slower, ...repositories.filter((of) => !slower.includes(of) && of.usual_ms !== null), ...repositories.filter((of) => of.usual_ms === null)] }]} />
      {total > repositories.length ? <p className="px-(--gutter) py-3 text-xs text-muted-foreground">The {count(repositories.length, "repository", "repositories")} that ran last are listed.</p> : null}
    </>
  );
}
