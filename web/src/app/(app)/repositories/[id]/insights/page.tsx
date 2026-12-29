import type { Metadata } from "next";
import { Suspense } from "react";
import { TableSkeleton } from "@/components/table/skeleton";
import { Flaky, WINDOWS as DAYS } from "@/features/history/flaky";
import { textOf, windowOf } from "@/features/history/query";
import { Speed, WINDOWS as RUNS } from "@/features/history/speed";
import { Pace } from "@/features/repository/pace";
import { repositoryHref } from "@/lib/routes";
import { repositoryOf } from "@/server/repositories";

export const metadata: Metadata = { title: "Insights" };

export default async function InsightsPage({ params, searchParams }: PageProps<"/repositories/[id]/insights">) {
  const [{ id }, raw] = await Promise.all([params, searchParams]);
  const found = await repositoryOf(id);
  // The frame has said so.
  if (!found.ok) return null;
  const { tenant, name } = found.value.repository;
  const where = { repo: `${tenant}/${name}`, tenant, name };
  const inside = repositoryHref(id, "insights");
  return (
    <>
      <Pace of={found.value} />
      <Suspense fallback={<TableSkeleton label="Reading the runs" rows={6} />}>
        <Speed where={where} runs={windowOf(raw, "runs", RUNS, "100")} job={textOf(raw, "job", 128)} pipeline={typeof raw.pipeline === "string" ? raw.pipeline : null} inside={inside} />
      </Suspense>
      <div className="mt-6 border-t">
        <Suspense fallback={<TableSkeleton label="Reading the flaky tests" rows={4} />}>
          <Flaky where={where} days={windowOf(raw, "days", DAYS, "30")} inside={inside} />
        </Suspense>
      </div>
    </>
  );
}
