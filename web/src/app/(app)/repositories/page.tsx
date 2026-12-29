import type { Metadata } from "next";
import { notFound, redirect } from "next/navigation";
import { Problem } from "@/components/page/load";
import { Refresh } from "@/components/shell/changes";
import { TopBar } from "@/components/shell/top-bar";
import { TableSkeleton } from "@/components/table/skeleton";
import { Empty } from "@/components/ui/empty";
import { AddRepositories } from "@/features/overview/add-repositories";
import { EveryRepository } from "@/features/overview/every-repository";
import { type RepositoryTab, repositoryHref } from "@/lib/routes";
import { ROWS, standingsOf } from "@/server/history";
import { repositoriesOf } from "@/server/organizations";
import { scope } from "@/server/scope";
import { Soon } from "@/server/soon";

export const metadata: Metadata = { title: "Repositories" };

/** Rows on one page. Beyond that somebody searches. */
const MOST = 1_000;
const TABS: RepositoryTab[] = ["insights", "settings"];

export default async function RepositoriesPage({ searchParams }: PageProps<"/repositories">) {
  const { open, tab, org, q, show } = await searchParams;
  if (typeof open === "string") {
    const [slug = "", name = ""] = open.split("/", 2);
    const found = /^[a-z0-9-]{1,63}$/.test(slug) ? (await repositoriesOf(slug)).repositories.find((each) => each.name === name) : undefined;
    if (!found) notFound();
    redirect(repositoryHref(found.id, TABS.find((each) => each === tab)));
  }
  const { all, chosen } = await scope();
  const own = all.filter(({ slug, role }) => chosen.includes(slug) && role === "admin").map(({ slug }) => slug);
  return (
    <>
      <TopBar page="Repositories" heading>
        <AddRepositories to={own} />
      </TopBar>
      <Soon fallback={<TableSkeleton label="Reading the repositories" rows={8} />}>{every(own, typeof org === "string" && chosen.length > 1 && chosen.includes(org) ? org : null, typeof q === "string" ? q.trim().slice(0, 100) : "", Math.min(MOST, Math.max(ROWS, Number(show) || 0)), chosen)}</Soon>
    </>
  );
}

async function every(own: string[], org: string | null, q: string, show: number, chosen: string[]) {
  const at = Date.now();
  const found = await standingsOf({ org, q, show });
  if (!found.ok) return <Problem fault={found.error} what="the repositories" />;
  return (
    <>
      <Refresh on={["repositories"]} at={at} />
      {found.value.total || org || q ? <EveryRepository of={found.value} org={org} q={q} chosen={chosen} /> : own.length ? (
        <Empty title="No repository yet" action={<AddRepositories to={own} />}>
          Add one from GitHub or from any other Git server. Its next push starts a run.
        </Empty>
      ) : (
        <Empty title="You were given no repository yet">An administrator of your organization gives access, repository by repository.</Empty>
      )}
    </>
  );
}
