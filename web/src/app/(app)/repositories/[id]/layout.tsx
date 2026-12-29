import type { Metadata } from "next";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Follows } from "@/components/shell/live";
import { TopBar } from "@/components/shell/top-bar";
import { ExternalLinkIcon } from "@/components/ui/icons";
import { place } from "@/features/organization/source-words";
import { BranchStanding } from "@/features/repository/standing";
import { StartRun } from "@/features/repository/start-run";
import { Unstarted } from "@/features/repository/unstarted";
import { RepositoryTabs } from "@/features/repository/tabs";
import { ALL_REPOSITORIES } from "@/lib/routes";
import { standing } from "@/server/organizations";
import { repositoryOf, repositorySummaryPath, sourceOf } from "@/server/repositories";
import { Soon } from "@/server/soon";

export async function generateMetadata({ params }: { params: Promise<{ id: string }> }): Promise<Metadata> {
  const found = await repositoryOf((await params).id);
  const name = found.ok ? found.value.repository.name : "Repository";
  return { title: { default: name, template: `%s · ${name} | Sentinel` } };
}

export default async function RepositoryLayout({ children, params }: LayoutProps<"/repositories/[id]">) {
  const { id } = await params;
  const at = Date.now();
  const found = await repositoryOf(id);
  if (!found.ok) {
    return (
      <>
        <TopBar trail={[{ label: "Repositories", href: ALL_REPOSITORIES }]} page="Repository" />
        <PageHead title="The repository could not be read" />
        <Problem fault={found.error} what="the repository" />
      </>
    );
  }
  const { tenant, name } = found.value.repository;
  const { admin, role } = await standing(tenant);
  return (
    <>
      <Follows tenant={tenant} />
      <TopBar trail={[{ label: "Repositories", href: ALL_REPOSITORIES }]} page={`${tenant}/${name}`} />
      <PageHead
        title={name}
        facts={
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <BranchStanding key={id} initial={found.value} at={at} path={repositorySummaryPath(id)} />
            <Soon fallback={null}>{() => origin(tenant, name)}</Soon>
          </span>
        }
        actions={admin || (role && role !== "reader") ? <StartRun slug={tenant} name={name} /> : null}
      />
      <RepositoryTabs id={id} name={name} admin={admin} />
      {found.value.unstarted ? <Unstarted id={id} of={found.value.unstarted} admin={admin} /> : null}
      {children}
    </>
  );
}

/** Where its code is. Only GitHub's address is known to be a page. */
async function origin(slug: string, name: string) {
  const found = await sourceOf(slug, name);
  if (!found.ok || !found.value.bound) return null;
  const where = place(found.value);
  if (found.value.kind !== "github") return <span className="break-all">{where}</span>;
  return (
    <a href={`https://${where}`} className="inline-flex items-center gap-1 break-all hover:text-foreground hover:underline">
      {where}
      <ExternalLinkIcon className="size-3.5 shrink-0" />
    </a>
  );
}
