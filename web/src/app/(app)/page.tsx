import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { type Work, workPath } from "@/api/aggregate";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { TopBar } from "@/components/shell/top-bar";
import { parseRunsFilter } from "@/features/feed/query";
import { FirstSteps } from "@/features/overview/first-steps";
import { Overview } from "@/features/overview/overview";
import { OverviewSkeleton } from "@/features/overview/skeleton";
import { runsHref } from "@/lib/routes";
import { readAggregate, required, session } from "@/server/controller";
import { scope } from "@/server/scope";
import { Soon } from "@/server/soon";

export const metadata: Metadata = { title: "Overview" };

export default async function OverviewPage({ searchParams }: PageProps<"/">) {
  const { repo, ...rest } = await searchParams;
  // What was once the list's address stands in mails and bookmarks.
  if (repo !== undefined) redirect(runsHref(parseRunsFilter({ repository: repo, ...rest })));
  return (
    <>
      <TopBar page="Overview" />
      <Soon fallback={<OverviewSkeleton />}>{() => now()}</Soon>
    </>
  );
}

async function now() {
  const [{ all, narrow, chosen }, current] = await Promise.all([scope(), session()]);
  const platform = current.ok && current.value.me.super_admin;
  const at = Date.now();
  const mine = all.filter(({ slug }) => chosen.includes(slug));
  const about = { one: narrow, slugs: chosen, platform, admin: mine.filter(({ role }) => role === "admin").map(({ slug }) => slug) };
  const answer = await required(await readAggregate<Work>(workPath(["active", "pending", "failed", "mine", "approvals", "day", "repositories", "queue", "workers", "care", ...(platform ? (["hosts", "updates"] as const) : [])], about)));
  if (!answer.ok) {
    return (
      <>
        <PageHead title="The overview could not be read" />
        <Problem fault={answer.error} what="your runs" />
      </>
    );
  }
  if (isNew(answer.value)) return <FirstSteps work={answer.value} tenants={mine} platform={platform} at={at} />;
  return <Overview key={chosen.join()} initial={answer.value} about={about} at={at} mayRun={mine.filter(({ role }) => role !== "reader").map(({ slug }) => slug)} />;
}

/** Nothing has ever run here, which is only so when every part was read. */
function isNew({ active, pending, failed = [], mine, repositories }: Work): boolean {
  const lists = [active, pending, mine, ...failed];
  return lists.every((list) => list?.ok && !list.value.runs.length) && Boolean(repositories?.ok && repositories.value.repositories.every(({ last_run_ms }) => last_run_ms === null));
}
