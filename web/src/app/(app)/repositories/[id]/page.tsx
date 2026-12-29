import { parseRunsFilter } from "@/features/feed/query";
import { runs } from "@/features/feed/runs";
import { RunsSkeleton } from "@/features/feed/skeleton";
import { repositoryHref } from "@/lib/routes";
import { repositoryOf } from "@/server/repositories";
import { Soon } from "@/server/soon";

export default async function RepositoryRunsPage({ params, searchParams }: PageProps<"/repositories/[id]">) {
  const [{ id }, raw] = await Promise.all([params, searchParams]);
  const found = await repositoryOf(id);
  // The frame has said so.
  if (!found.ok) return null;
  const { tenant, name } = found.value.repository;
  return <Soon fallback={<RunsSkeleton />}>{() => runs({ filter: { ...parseRunsFilter(raw), repository: `${tenant}/${name}` }, page: repositoryHref(id) })}</Soon>;
}
