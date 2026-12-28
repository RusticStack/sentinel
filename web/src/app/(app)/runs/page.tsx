import type { Metadata } from "next";
import { type ReactNode, Suspense } from "react";
import { Problem } from "@/components/page/load";
import { Refresh } from "@/components/shell/changes";
import { TopBar } from "@/components/shell/top-bar";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { SearchField } from "@/features/feed/frozen-toolbar";
import { namesOf, parseRunsFilter } from "@/features/feed/query";
import { readRuns } from "@/features/feed/read";
import { RunList } from "@/features/feed/run-list";
import { RunsSkeleton } from "@/features/feed/skeleton";
import { type RunsFilter, runsHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { scope } from "@/server/scope";

export async function generateMetadata({ searchParams }: PageProps<"/runs">): Promise<Metadata> {
  const { repository } = parseRunsFilter(await searchParams);
  return { title: repository ? `Runs of ${repository}` : "Runs" };
}

export default async function RunsPage({ searchParams }: PageProps<"/runs">) {
  const filter = parseRunsFilter(await searchParams);
  return (
    <>
      <TopBar trail={filter.repository ? [{ label: "Runs", href: runsHref() }] : []} page={filter.repository ?? "Runs"} heading />
      <Suspense fallback={<RunsSkeleton />}>
        <Runs filter={filter} />
      </Suspense>
    </>
  );
}

async function Runs({ filter }: { filter: RunsFilter }) {
  const { narrow } = await scope();
  const at = Date.now();
  const feed = await required(await readRuns(read, filter, narrow));
  if (feed.ok && feed.value.runs.length) return <RunList key={JSON.stringify({ ...filter, run: undefined, narrow })} initial={feed.value} at={at} filter={filter} narrow={narrow} />;
  return (
    <>
      <SearchField filter={filter} />
      {feed.ok ? (
        <>
          <Refresh on={["runs"]} at={at} />
          <Nothing filter={filter} among={feed.value.among} />
        </>
      ) : <Problem fault={feed.error} what="your runs" />}
    </>
  );
}

function Nothing({ filter, among }: { filter: RunsFilter; among: number | null }) {
  const names = namesOf(filter);
  const say = (title: string, children: ReactNode, action?: ReactNode) => (
    <Empty title={title} action={action} className="border-t">
      {children}
    </Empty>
  );
  if (names.length === 1 && filter.repository) return say("No runs yet", "Push to this repository, or start a run of it from the command line.");
  if (names.length || filter.after) {
    return say(
      "No run matches",
      <>
        The filters are: {names.join(", ") || "older than the oldest run"}.{filter.q && among !== null ? ` No branch has this name, and it is in none of the ${among} newest runs.` : null}
      </>,
      <Link href={runsHref()} className={buttonVariants()}>
        Clear filters
      </Link>,
    );
  }
  return say(
    "No runs yet",
    "Push to a connected repository, or start a run from the command line.",
    <Link href="/organizations" className={buttonVariants({ variant: "primary" })}>
      Connect a repository
    </Link>,
  );
}
