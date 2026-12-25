import type { Metadata } from "next";
import { Link } from "@/ui/link";
import { type ReactNode, Suspense } from "react";
import { FEED_PATH, type Feed as FeedData, type FeedRun } from "@/api/aggregate";
import type { Loaded } from "@/api/loaded";
import type { Repositories, RunPage } from "@/api/types";
import { FeedFilterForm } from "@/features/feed/filter";
import { KeepCurrent } from "@/features/feed/keep-current";
import { RunTable } from "@/features/feed/run-table";
import { type FeedQuery, parseFeedQuery } from "@/features/feed/query";
import { count } from "@/lib/format";
import { feedHref } from "@/lib/routes";
import { read, readAggregate, required, session } from "@/server/controller";
import { Load, Skeleton } from "@/ui/load";
import { Retry } from "@/ui/retry";

export const metadata: Metadata = { title: "Runs" };

export default async function FeedPage({ searchParams }: PageProps<"/">) {
  const query = parseFeedQuery(await searchParams);
  return (
    <main id="main" className="mx-auto max-w-page px-4 lg:px-6 py-6">
      <h1 className="text-title">{query.repo ?? "Runs"}</h1>
      {/* A new question gets a new skeleton; the old answer must not stand under it. */}
      <Suspense key={JSON.stringify(query)} fallback={<FeedSkeleton />}>
        {query.repo ? <RepositoryRuns repo={query.repo} query={query} /> : <AllRuns query={query} />}
      </Suspense>
    </main>
  );
}

const FeedSkeleton = () => (
  <>
    <Skeleton className="mt-4 h-28 sm:h-14" label="Reading runs" />
    <Skeleton className="mt-4 h-[36rem]" label="" />
  </>
);

async function AllRuns({ query }: { query: FeedQuery }) {
  const feed = await required(await readAggregate<FeedData>(FEED_PATH));
  return (
    <Load of={feed} what="your runs">
      {({ runs, repositories, failed, unread }) => (
        <>
          <FeedFilterForm query={query} repositories={repositories.map(({ tenant, name }) => `${tenant}/${name}`)} />
          {failed.length ? (
            <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2 rounded-panel bg-warn-wash px-4 py-3">
              <p className="min-w-0 flex-1 basis-64">
                <strong>Some runs are missing.</strong> The controller did not answer for{" "}
                {failed.map(({ tenant, repository }) => (repository ? `${tenant}/${repository}` : tenant)).join(", ")}.
              </p>
              <Retry />
            </div>
          ) : null}
          {runs.length ? (
            <>
              <RunTable runs={runs} caption="Newest runs across your repositories" />
              <Footer runs={runs}>
                {unread
                  ? `From ${repositories.length - unread} of ${repositories.length} repositories. Choose a repository to see the others and older runs.`
                  : "Choose a repository to see older runs."}
              </Footer>
            </>
          ) : failed.length ? null : (
            <Empty repositories={repositories.length} />
          )}
        </>
      )}
    </Load>
  );
}

async function RepositoryRuns({ repo, query }: { repo: string; query: FeedQuery }) {
  const [tenant = "", name = ""] = repo.split("/", 2);
  const search = new URLSearchParams({ limit: "50" });
  if (query.by && query.q && !query.problem) search.set(query.by, query.q);
  if (query.before) search.set("before", query.before);
  const [page, repositories] = await Promise.all([
    read<RunPage>(`/api/v1/tenants/${encodeURIComponent(tenant)}/repos/${encodeURIComponent(name)}/runs?${search}`).then(required),
    allRepositories(),
  ]);
  return (
    <>
      <FeedFilterForm query={query} repositories={repositories.names} incomplete={!repositories.complete} />
      <Load of={page} what={`the runs of ${repo}`}>
        {({ runs, next }) => {
          const rows: FeedRun[] = runs.map((run) => ({ ...run, tenant, repository: name }));
          if (!rows.length) {
            return (
              <p className="mt-8 max-w-prose text-quiet">
                {query.q ? "No run matches. Check the spelling, or clear the search to see every run." : "This repository has no runs yet."}
              </p>
            );
          }
          return (
            <>
              <RunTable runs={rows} caption={`Runs of ${repo}`} single />
              <Footer runs={rows}>
                <span className="flex flex-wrap gap-4">
                  {query.before ? (
                    <Link className="underline" href={feedHref({ ...query, before: undefined })}>
                      Newest runs
                    </Link>
                  ) : null}
                  {next ? (
                    <Link className="underline" href={feedHref({ ...query, before: next })}>
                      Older runs
                    </Link>
                  ) : (
                    "These are the oldest runs."
                  )}
                </span>
              </Footer>
            </>
          );
        }}
      </Load>
    </>
  );
}

/** Pages of 100 repositories read per organization, for the choice in the filter. */
const MAX_PAGES = 20;

async function repositoriesOf(slug: string): Promise<{ names: string[]; complete: boolean }> {
  const names: string[] = [];
  let after: string | null = null;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page: Loaded<Repositories> = await read(`/api/v1/tenants/${encodeURIComponent(slug)}/repos${after ? `?after=${after}` : ""}`);
    if (!page.ok) return { names, complete: false };
    for (const { name } of page.value.repos) names.push(`${slug}/${name}`);
    after = page.value.next;
    if (!after) return { names, complete: true };
  }
  return { names, complete: false };
}

async function allRepositories(): Promise<{ names: string[]; complete: boolean }> {
  const current = await session();
  if (!current.ok) return { names: [], complete: false };
  const lists = await Promise.all(current.value.tenants.map(({ slug }) => repositoriesOf(slug)));
  return { names: lists.flatMap(({ names }) => names).sort(), complete: lists.every(({ complete }) => complete) };
}

function Footer({ runs, children }: { runs: FeedRun[]; children: ReactNode }) {
  const unsettled = runs.filter(({ state }) => state === "active" || state === "pending").length;
  return (
    <div className="mt-4 flex flex-wrap items-center justify-between gap-x-6 gap-y-2 text-small text-quiet">
      <div>{children}</div>
      {unsettled ? <KeepCurrent label={`Refresh every 20 s while ${count(unsettled, "run is", "runs are")} unfinished`} /> : null}
    </div>
  );
}

function Empty({ repositories }: { repositories: number }) {
  return (
    <div className="mt-8 max-w-prose space-y-2">
      <h2 className="text-lead">{repositories ? "No runs yet" : "No repositories yet"}</h2>
      <p className="text-quiet">
        {repositories
          ? "Add a .sentinel.yml to a connected repository and push it. The run it starts appears here."
          : "You see the runs of every repository your organizations have connected. Ask an administrator to add you to an organization, or to connect a repository."}
      </p>
    </div>
  );
}
