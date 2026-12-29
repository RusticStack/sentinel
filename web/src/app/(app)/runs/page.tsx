import type { Metadata } from "next";
import { TopBar } from "@/components/shell/top-bar";
import { parseRunsFilter } from "@/features/feed/query";
import { runs } from "@/features/feed/runs";
import { RunsSkeleton } from "@/features/feed/skeleton";
import { runsHref } from "@/lib/routes";
import { Soon } from "@/server/soon";

export const metadata: Metadata = { title: "Runs" };

export default async function RunsPage({ searchParams }: PageProps<"/runs">) {
  const filter = parseRunsFilter(await searchParams);
  return (
    <>
      <TopBar page="Runs" heading />
      <Soon fallback={<RunsSkeleton />}>{() => runs({ filter, page: runsHref() })}</Soon>
    </>
  );
}
