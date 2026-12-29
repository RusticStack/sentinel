import type { Route } from "next";
import type { FlakyTest, FlakyTests } from "@/api/work";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Command, Disclosure } from "@/components/page/disclosure";
import { type Column, DataTable } from "@/components/table/data-table";
import { Ago } from "@/components/time/elapsed";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { count, NONE } from "@/lib/format";
import { flakyHref, searchLogsHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import type { Where } from "@/server/history";
import { repositoryPath } from "@/server/organizations";
import { Filters, WindowSelect } from "./frame";
import { flakySentence } from "./words";

export const WINDOWS = ["7", "14", "30", "90", "365"];
const LIMIT = 100;
const rate = (bps: number) => `${(bps / 100).toFixed(bps < 1000 ? 1 : 0)}\u202f%`;

/** Which test is flaky? */
export async function Flaky({ where, days, inside }: { where: Where; days: string; /** The page of the repository that this is a part of. */ inside?: Route }) {
  const found = await required(await read<FlakyTests>(`${repositoryPath(where.tenant, where.name)}/flakes?days=${days}&limit=${LIMIT}`));
  const filters = (
    <Filters action={inside ?? flakyHref()} repo={where.repo} fixed={Boolean(inside)} label={inside && "Which days"}>
      <WindowSelect name="days" label="How far back" value={days} options={WINDOWS} of="day" />
    </Filters>
  );
  if (!found.ok) {
    return (
      <>
        <PageHead title="The flaky tests could not be read" part={Boolean(inside)} />
        {filters}
        <Problem fault={found.error} what={`the flaky tests of ${where.repo}`} />
      </>
    );
  }
  const { tests, broken, truncated, window } = found.value;
  const worst = Math.max(...tests.map(({ rate_bps }) => rate_bps), 1);
  const columns: Column<FlakyTest>[] = [
    {
      head: "Test",
      cell: ({ name, suite }) => (
        <span className="block min-w-0">
          <span className="block font-mono text-xs [overflow-wrap:anywhere] md:truncate" title={name}>{name}</span>
          {suite ? <span className="block truncate text-xs font-normal text-muted-foreground">{suite}</span> : null}
        </span>
      ),
    },
    {
      head: "Failed, then passed on the same commit",
      width: "w-80",
      cell: ({ rate_bps, flakes, commits }) => (
        <span className="flex items-center gap-3">
          <span aria-hidden="true" className="h-3 w-24 max-md:hidden">
            <span className="block h-full bg-warn" style={{ width: `${Math.max(3, (rate_bps / worst) * 100)}%` }} />
          </span>
          <span className="whitespace-nowrap"><span className="text-foreground">{rate(rate_bps)}</span>, {flakes.toLocaleString("en")} of {count(commits, "commit")}</span>
        </span>
      ),
    },
    { head: "Failed attempts", width: "w-36", align: "end", priority: 2, phone: "off", cell: ({ failed, attempts }) => <span className="text-muted-foreground">{failed.toLocaleString("en")} of {attempts.toLocaleString("en")}</span> },
    { head: "Last failure", width: "w-32", align: "end", cell: ({ last_failed_ms }) => (last_failed_ms ? <Ago ms={last_failed_ms} /> : NONE) },
    { head: "Its output", silent: true, width: "w-28", align: "end", priority: 3, phone: "off", cell: ({ name }) => <Link href={searchLogsHref({ repo: where.repo, q: name.split("/").at(-1)!.slice(0, 200) })} className="text-xs text-muted-foreground hover:text-foreground hover:underline">Find in logs</Link> },
  ];
  return (
    <>
      <PageHead
        part={Boolean(inside)}
        title={flakySentence(found.value, LIMIT)}
        facts={
          <>
            {tests.length ? "A test is flaky when it failed and then passed on the same commit: only another attempt made the difference." : window.rows ? `${window.rows.toLocaleString("en")} test results were read, and none failed and then passed on the same commit.` : null}
            {broken ? ` ${count(broken, "more test")} failed on every attempt, so ${broken === 1 ? "it is" : "they are"} broken rather than flaky.` : null}
            {window.days < Number(days) ? ` Test results are kept for ${count(window.days, "day")}.` : null}
          </>
        }
      />
      {filters}
      {truncated ? <p className="border-t px-(--gutter) py-2.5 text-warn">There are more results than are kept, so these numbers cover only the newest.</p> : null}
      {tests.length ? <DataTable label="Flaky tests, worst first" columns={columns} rowKey={({ identity }) => identity} groups={[{ key: "all", rows: tests }]} /> : null}
      {!tests.length && !window.rows ? (
        <Empty title="This list needs test reports: JUnit XML or go test JSON." className="border-t">
          <div className="mt-2 max-w-xl">
            <Disclosure title="How to add one">
              <p>Let the job keep the report as an artifact, also when it fails. In the pipeline, beside its steps:</p>
              <Command>{"artifacts:\n  - name: tests\n    paths: [junit.xml]\n    when: always"}</Command>
              <p>The file is called junit.xml, or ends in .junit.xml, or is TEST-*.xml. For Go no file is needed: what go test -json prints is read from the log.</p>
            </Disclosure>
          </div>
        </Empty>
      ) : null}
    </>
  );
}
