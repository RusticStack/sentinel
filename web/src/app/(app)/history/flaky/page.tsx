import type { Metadata } from "next";
import { Suspense } from "react";
import type { FlakyTests } from "@/api/work";
import { HistoryPage, RepositoryForm, WindowField } from "@/features/history/frame";
import { repositoryOf, windowOf } from "@/features/history/query";
import { count, NONE } from "@/lib/format";
import { read, required } from "@/server/controller";
import { repositoryPath } from "@/server/organizations";
import { Load, Skeleton } from "@/ui/load";
import { Nothing } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";
import { Ago } from "@/ui/time";

export const metadata: Metadata = { title: "Flaky tests" };

const WINDOWS = ["1", "7", "14", "30", "90"];
const LIMIT = 100;

export default async function FlakyPage({ searchParams }: PageProps<"/history/flaky">) {
  const raw = await searchParams;
  const where = repositoryOf(raw);
  const days = windowOf(raw, "days", WINDOWS, "14");
  return (
    <HistoryPage view="flaky" title="Flaky tests" repo={where?.repo ?? null}>
      <RepositoryForm action="/history/flaky" label="Choose where to look" submit="Show flaky tests" repo={where?.repo ?? null}>
        <WindowField label="Last" name="days" value={days} options={WINDOWS.map((value) => ({ value, label: count(Number(value), "day") }))} />
      </RepositoryForm>
      <div className="mt-6">
        <p className="max-w-prose text-quiet">
          A test is flaky when it failed and then passed on the same commit, so that only a new attempt made the difference. This is counted from the JUnit and Go test reports of your runs.
        </p>
        {where ? (
          <Suspense key={`${where.repo} ${days}`} fallback={<Skeleton className="mt-4 h-96" label="Reading flaky tests" />}>
            <Tests repo={where.repo} path={`${repositoryPath(where.tenant, where.name)}/flakes?days=${days}&limit=${LIMIT}`} />
          </Suspense>
        ) : (
          <p className="mt-4 text-quiet">Choose a repository to see its flaky tests.</p>
        )}
      </div>
    </HistoryPage>
  );
}

async function Tests({ repo, path }: { repo: string; path: string }) {
  const found = await required(await read<FlakyTests>(path));
  return (
    <div className="mt-4 space-y-4">
      <Load of={found} what={`the flaky tests of ${repo}`}>
        {({ tests, broken, truncated, window }) => (
          <>
            {broken ? (
              <p>
                {count(broken, "more test")} failed on every attempt. {broken === 1 ? "It is" : "They are"} broken rather than flaky, and not listed here.
              </p>
            ) : null}
            {truncated ? <p className="text-warn">There are more results than are kept, so these numbers cover only the newest.</p> : null}
            {tests.length ? (
              <Table caption={`Flaky tests of ${repo}, worst first`} columns={["Test", { label: "Flaky on", number: true }, { label: "Failed", number: true }, { label: "Last failure", number: true }]}>
                {tests.map((test) => (
                  <Row key={test.identity}>
                    <Name>
                      <span className="break-all">{test.name}</span>
                      {test.suite ? <span className="block text-small font-normal break-all text-quiet">{test.suite}</span> : null}
                    </Name>
                    <Cell label="Flaky on" number>
                      {(test.rate_bps / 100).toFixed(1)}% <span className="text-quiet">({test.flakes} of {count(test.commits, "commit")})</span>
                    </Cell>
                    <Cell label="Failed" number>
                      {test.failed} of {count(test.attempts, "attempt")}
                    </Cell>
                    <Cell label="Last failure" number>
                      {test.last_failed_ms ? <Ago ms={test.last_failed_ms} /> : NONE}
                    </Cell>
                  </Row>
                ))}
              </Table>
            ) : window.rows ? (
              <p>No test flaked in this time.</p>
            ) : (
              <Nothing>No test results were reported in this time. A job reports them by storing a JUnit or Go test report as an artifact, or by printing Go's JSON test output.</Nothing>
            )}
            {tests.length === LIMIT ? <p className="text-quiet">Only the {LIMIT} worst are shown.</p> : null}
          </>
        )}
      </Load>
    </div>
  );
}
