import type { Metadata } from "next";
import { type ReactNode, Suspense } from "react";
import type { RunPage, RunSummary } from "@/api/types";
import { FeedFilterForm } from "@/features/feed/filter";
import { KeepCurrent } from "@/features/feed/keep-current";
import { feedPath, type FeedQuery, parseFeedQuery } from "@/features/feed/query";
import { RunTable } from "@/features/feed/run-table";
import { count } from "@/lib/format";
import { feedHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { allRepositories } from "@/server/organizations";
import { Link } from "@/ui/link";
import { Load, Skeleton } from "@/ui/load";

export const metadata: Metadata = { title: "Runs" };

export default async function FeedPage({ searchParams }: PageProps<"/">) {
  const query = parseFeedQuery(await searchParams);
  return (
    <main id="main" className="mx-auto max-w-page px-4 lg:px-6 py-6">
      <h1 className="text-title">{query.repo ?? "Runs"}</h1>
      {/* A new question gets a new skeleton; the old answer must not stand under it. */}
      <Suspense key={JSON.stringify(query)} fallback={<FeedSkeleton />}>
        <Runs query={query} />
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

async function Runs({ query }: { query: FeedQuery }) {
  const [page, repositories] = await Promise.all([read<RunPage>(feedPath(query)).then(required), allRepositories()]);
  const { repo, q, state, after } = query;
  return (
    <>
      <FeedFilterForm query={query} repositories={repositories.names} incomplete={!repositories.complete} />
      <Load of={page} what={repo ? `the runs of ${repo}` : "your runs"}>
        {({ runs, next }) =>
          runs.length ? (
            <>
              <RunTable runs={runs} caption={repo ? `Runs of ${repo}` : "Newest runs across your repositories"} single={Boolean(repo)} />
              <Footer runs={runs}>
                <span className="flex flex-wrap gap-4">
                  {after ? (
                    <Link className="underline" href={feedHref({ ...query, after: undefined })}>
                      Newest runs
                    </Link>
                  ) : null}
                  {next ? (
                    <Link className="underline" href={feedHref({ ...query, after: next })}>
                      Older runs
                    </Link>
                  ) : (
                    "These are the oldest runs."
                  )}
                </span>
              </Footer>
            </>
          ) : q || state || after ? (
            <p className="mt-8 max-w-prose text-quiet">No run matches. Check the spelling, or clear the search to see every run.</p>
          ) : repo ? (
            <p className="mt-8 max-w-prose text-quiet">This repository has no runs yet.</p>
          ) : (
            <Empty repositories={repositories.names.length > 0 || !repositories.complete} />
          )
        }
      </Load>
    </>
  );
}

function Footer({ runs, children }: { runs: RunSummary[]; children: ReactNode }) {
  const unsettled = runs.filter(({ state }) => state === "active" || state === "pending").length;
  return (
    <div className="mt-4 flex flex-wrap items-center justify-between gap-x-6 gap-y-2 text-small text-quiet">
      <div>{children}</div>
      {unsettled ? <KeepCurrent label={`Refresh while ${count(unsettled, "run is", "runs are")} unfinished`} /> : null}
    </div>
  );
}

function Empty({ repositories }: { repositories: boolean }) {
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
