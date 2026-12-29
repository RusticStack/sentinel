import { Suspense } from "react";
import { parseRunsFilter } from "@/features/feed/query";
import { Runs } from "@/features/feed/runs";
import { RunsSkeleton } from "@/features/feed/skeleton";
import { repositoryHref } from "@/lib/routes";
import { repositoryOf } from "@/server/repositories";

export default async function RepositoryRunsPage({ params, searchParams }: PageProps<"/repositories/[id]">) {
  const [{ id }, raw] = await Promise.all([params, searchParams]);
  const found = await repositoryOf(id);
  // The frame has said so.
  if (!found.ok) return null;
  const { tenant, name } = found.value.repository;
  return (
    <Suspense fallback={<RunsSkeleton />}>
      <Runs filter={{ ...parseRunsFilter(raw), repository: `${tenant}/${name}` }} page={repositoryHref(id)} />
    </Suspense>
  );
}
