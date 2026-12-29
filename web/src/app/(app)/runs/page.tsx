import type { Metadata } from "next";
import { Suspense } from "react";
import { TopBar } from "@/components/shell/top-bar";
import { parseRunsFilter } from "@/features/feed/query";
import { Runs } from "@/features/feed/runs";
import { RunsSkeleton } from "@/features/feed/skeleton";
import { runsHref } from "@/lib/routes";

export const metadata: Metadata = { title: "Runs" };

export default async function RunsPage({ searchParams }: PageProps<"/runs">) {
  const filter = parseRunsFilter(await searchParams);
  return (
    <>
      <TopBar page="Runs" heading />
      <Suspense fallback={<RunsSkeleton />}>
        <Runs filter={filter} page={runsHref()} />
      </Suspense>
    </>
  );
}
