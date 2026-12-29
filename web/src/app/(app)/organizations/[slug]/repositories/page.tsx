import type { Metadata } from "next";
import { cache } from "react";
import type { RepositoriesBrief } from "@/api/types";
import { Problem } from "@/components/page/load";
import { Refresh } from "@/components/shell/changes";
import { TableSkeleton } from "@/components/table/skeleton";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { OrganizationPage } from "@/features/organization/page";
import { type RepositoryRow, RepositoryTable } from "@/features/organization/repository-table";
import { count } from "@/lib/format";
import { addRepositoriesHref } from "@/lib/places";
import { reported, syncOf } from "@/server/exchange";
import { repositoriesOf, standing, tenantPath } from "@/server/organizations";
import { readAll } from "@/server/pages";

export const metadata: Metadata = { title: "Repositories" };

export default async function RepositoriesPage({ params, searchParams }: PageProps<"/organizations/[slug]/repositories">) {
  const [{ slug }, { show }] = await Promise.all([params, searchParams]);
  // The longest read of the page begins before the frame's.
  void summaryOf(slug);
  const { admin } = await standing(slug);
  return (
    <OrganizationPage
      slug={slug}
      section="repositories"
      title="Repositories"
      facts={() => RepositoryFacts({ slug, admin })}
      actions={
        admin ? (
          <Link href={addRepositoriesHref(slug)} className={buttonVariants({ variant: "primary", size: "sm" })}>
            Add<span className="max-sm:sr-only"> repositories</span>
          </Link>
        ) : null
      }
      skeleton={<TableSkeleton label="Reading the repositories" rows={8} columns={4} />}
    >
      {() => RepositoryList({ slug, admin, waiting: show === "waiting" })}
    </OrganizationPage>
  );
}

const summaryOf = cache((slug: string) => readAll(`/api/v1/repositories/summary?brief=true&tenant=${encodeURIComponent(slug)}`, ({ repositories }: RepositoriesBrief) => repositories, 500));

async function RepositoryFacts({ slug, admin }: { slug: string; admin: boolean }) {
  const [{ repositories, complete, fault }, sync] = await Promise.all([repositoriesOf(slug), syncOf(slug)]);
  if (fault && !repositories.length) return null;
  const late = sync ? repositories.filter(({ name }) => sync.of.has(name) && reported(sync.of.get(name)!, sync.now).late).length : 0;
  return (
    <>
      {complete ? "" : "The first "}
      {count(repositories.length, "repository", "repositories")}
      {admin ? "" : " that you were given"}
      {late ? `, ${late} more than a minute behind on GitHub` : ""}.
    </>
  );
}

async function RepositoryList({ slug, admin, waiting }: { slug: string; admin: boolean; waiting: boolean }) {
  const at = Date.now();
  const [{ repositories, fault }, summary, sync] = await Promise.all([repositoriesOf(slug), summaryOf(slug), syncOf(slug)]);
  const known = new Map(summary.ok ? summary.value.map((each) => [each.repository.name, each]) : []);
  const rows = repositories.map(({ id, name }): RepositoryRow => {
    const of = known.get(name);
    const github = sync?.of.get(name);
    return { id, name, ...(of ? { state: of.state, last_run_ms: of.last_run_ms, usual_ms: of.usual_ms } : null), ...(github ? { github: reported(github, sync!.now) } : null) };
  });
  rows.sort((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }));
  return (
    <>
      <Refresh on={["repositories"]} at={at} />
      {fault ? <Problem fault={fault} what={rows.length ? "the rest of the repositories" : "the repositories"} /> : null}
      {rows.length ? (
        <RepositoryTable slug={slug} admin={admin} repositories={rows} waiting={waiting} />
      ) : fault ? null : (
        <Empty
          className="border-t"
          title={admin ? "No repository yet" : "You were given no repository yet"}
          action={
            admin ? (
              <Link href={addRepositoriesHref(slug)} className={buttonVariants({ variant: "primary" })}>
                Add repositories
              </Link>
            ) : null
          }
        >
          {admin ? "Add one from GitHub or from any other Git server. Its next push starts a run." : `An administrator of ${slug} gives access, repository by repository.`}
        </Empty>
      )}
    </>
  );
}
