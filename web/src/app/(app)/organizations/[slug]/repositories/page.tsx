import type { Metadata } from "next";
import { cache } from "react";
import type { Loaded } from "@/api/loaded";
import type { RepositoriesSummary } from "@/api/types";
import type { RepositorySync, Sync } from "@/api/work";
import { Problem } from "@/components/page/load";
import { Refresh } from "@/components/shell/changes";
import { TableSkeleton } from "@/components/table/skeleton";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { OrganizationPage } from "@/features/organization/page";
import { type Reported, type RepositoryRow, RepositoryTable } from "@/features/organization/repository-table";
import { count, duration } from "@/lib/format";
import { addRepositoriesHref } from "@/lib/places";
import { read } from "@/server/controller";
import { repositoriesOf, standing, tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Repositories" };

export default async function RepositoriesPage({ params }: PageProps<"/organizations/[slug]/repositories">) {
  const { slug } = await params;
  const { admin } = await standing(slug);
  return (
    <OrganizationPage
      slug={slug}
      section="repositories"
      title="Repositories"
      facts={<RepositoryFacts slug={slug} admin={admin} />}
      actions={
        admin ? (
          <Link href={addRepositoriesHref(slug)} className={buttonVariants({ variant: "primary", size: "sm" })}>
            Add<span className="max-sm:sr-only"> repositories</span>
          </Link>
        ) : null
      }
      skeleton={<TableSkeleton label="Reading the repositories" rows={8} columns={4} />}
    >
      <RepositoryList slug={slug} admin={admin} />
    </OrganizationPage>
  );
}

/** From here on a result or an event that waits is worth a look; most take seconds. */
const LATE_MS = 60_000;
/** Pages of 100 repositories whose exchange with GitHub is read. */
const SYNC_PAGES = 5;

/** What waits between Sentinel and GitHub, by repository; null when it could not be read. */
const syncOf = cache(async (slug: string): Promise<{ now: number; of: Map<string, RepositorySync> } | null> => {
  const of = new Map<string, RepositorySync>();
  let after: string | null = null;
  let now = 0;
  for (let i = 0; i < SYNC_PAGES; i++) {
    const page: Loaded<Sync> = await read<Sync>(`${tenantPath(slug)}/sync?limit=100${after ? `&after=${after}` : ""}`);
    if (!page.ok) return null;
    now = page.value.now_ms;
    for (const each of page.value.repos) of.set(each.name, each);
    after = page.value.next;
    if (!after) break;
  }
  return { now, of };
});

function reported({ pending, oldest_pending_ms, open_deliveries, oldest_delivery_ms, refused, last_published_ms }: RepositorySync, now: number): Reported {
  const oldest = Math.min(oldest_pending_ms ?? now, oldest_delivery_ms ?? now);
  const waiting = [pending ? count(pending, "result") : "", open_deliveries ? count(open_deliveries, "event") : ""].filter(Boolean).join(" and ");
  const since = now - oldest;
  return {
    late: since > LATE_MS,
    text: [waiting ? `${waiting} waiting${since >= 1000 ? ` for ${duration(since)}` : ""}` : "", refused ? `${count(refused, "result")} refused in 24 hours` : ""].filter(Boolean).join(", "),
    published_ms: last_published_ms,
  };
}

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

async function RepositoryList({ slug, admin }: { slug: string; admin: boolean }) {
  const at = Date.now();
  const [{ repositories, fault }, summary, sync] = await Promise.all([repositoriesOf(slug), read<RepositoriesSummary>(`/api/v1/repositories/summary?limit=100&tenant=${encodeURIComponent(slug)}`), syncOf(slug)]);
  const known = new Map(summary.ok ? summary.value.repositories.filter(({ repository }) => repository.tenant === slug).map((each) => [each.repository.name, each]) : []);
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
        <RepositoryTable slug={slug} admin={admin} repositories={rows} />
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
