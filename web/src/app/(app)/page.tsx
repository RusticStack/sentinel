import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { Suspense } from "react";
import { type Work, workPath } from "@/api/aggregate";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Refresh } from "@/components/shell/changes";
import { TopBar } from "@/components/shell/top-bar";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { parseRunsFilter } from "@/features/feed/query";
import { Overview } from "@/features/overview/overview";
import { OverviewSkeleton } from "@/features/overview/skeleton";
import { runsHref } from "@/lib/routes";
import { readAggregate, required, session } from "@/server/controller";
import { scope } from "@/server/scope";

export const metadata: Metadata = { title: "Overview" };

export default async function OverviewPage({ searchParams }: PageProps<"/">) {
  const { repo, ...rest } = await searchParams;
  // What was once the list's address stands in mails and bookmarks.
  if (repo !== undefined) redirect(runsHref(parseRunsFilter({ repository: repo, ...rest })));
  return (
    <>
      <TopBar page="Overview" />
      <Suspense fallback={<OverviewSkeleton />}>
        <Now />
      </Suspense>
    </>
  );
}

async function Now() {
  const [{ all, narrow, chosen }, current] = await Promise.all([scope(), session()]);
  const platform = current.ok && current.value.me.super_admin;
  const at = Date.now();
  const mine = all.filter(({ slug }) => chosen.includes(slug));
  const about = { one: narrow, slugs: chosen, admin: mine.filter(({ role }) => role === "admin").map(({ slug }) => slug) };
  const answer = await required(await readAggregate<Work>(workPath(["active", "pending", "failed", "mine", "day", "repositories", "queue", "workers", "care", ...(platform ? (["hosts"] as const) : [])], about)));
  if (!answer.ok) {
    return (
      <>
        <PageHead title="The overview could not be read" />
        <Problem fault={answer.error} what="your runs" />
      </>
    );
  }
  if (isNew(answer.value)) return <Start at={at} connected={Boolean(answer.value.repositories?.ok && answer.value.repositories.value.total)} />;
  return <Overview key={chosen.join()} initial={answer.value} about={about} at={at} mayRun={mine.filter(({ role }) => role !== "reader").map(({ slug }) => slug)} />;
}

/** Nothing has ever run here, which is only so when every part was read. */
function isNew({ active, pending, failed = [], mine, repositories }: Work): boolean {
  const lists = [active, pending, mine, ...failed];
  return lists.every((list) => list?.ok && !list.value.runs.length) && Boolean(repositories?.ok && repositories.value.repositories.every(({ last_run_ms }) => last_run_ms === null));
}

const Start = ({ at, connected }: { at: number; connected: boolean }) => (
  <>
    <Refresh on={["runs", "repositories"]} at={at} />
    <PageHead title="No runs yet" facts={connected ? "Push to a connected repository, or start a run from the command line." : "Connect a repository, and its next push is the first run."} />
    <div className="px-(--gutter)">
      <Link href="/organizations" className={buttonVariants({ variant: connected ? "secondary" : "primary" })}>
        Connect a repository
      </Link>
    </div>
  </>
);
