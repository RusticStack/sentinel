import type { Metadata } from "next";
import { notFound, redirect } from "next/navigation";
import { Suspense } from "react";
import { Problem } from "@/components/page/load";
import { Refresh } from "@/components/shell/changes";
import { TopBar } from "@/components/shell/top-bar";
import { TableSkeleton } from "@/components/table/skeleton";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { Repositories } from "@/features/overview/repositories";
import { addRepositoriesHref } from "@/lib/places";
import { type RepositoryTab, repositoryHref } from "@/lib/routes";
import { summaryOf } from "@/server/history";
import { repositoriesOf } from "@/server/organizations";
import { scope } from "@/server/scope";

export const metadata: Metadata = { title: "Repositories" };

/** As many as the controller sums up at once. */
const MOST = 100;
const TABS: RepositoryTab[] = ["insights", "settings"];

export default async function RepositoriesPage({ searchParams }: PageProps<"/repositories">) {
  const { open, tab } = await searchParams;
  if (typeof open === "string") {
    const [slug = "", name = ""] = open.split("/", 2);
    const found = /^[a-z0-9-]{1,63}$/.test(slug) ? (await repositoriesOf(slug)).repositories.find((each) => each.name === name) : undefined;
    if (!found) notFound();
    redirect(repositoryHref(found.id, TABS.find((each) => each === tab)));
  }
  const { all, chosen } = await scope();
  const own = all.find(({ slug, role }) => chosen.includes(slug) && role === "admin")?.slug;
  return (
    <>
      <TopBar page="Repositories" heading>
        {own ? (
          <Link href={addRepositoriesHref(own)} className={buttonVariants({ size: "sm" })}>
            Add
          </Link>
        ) : null}
      </TopBar>
      <Suspense fallback={<TableSkeleton label="Reading the repositories" rows={8} />}>
        <All />
      </Suspense>
    </>
  );
}

async function All() {
  const at = Date.now();
  const found = await summaryOf(MOST);
  if (!found.ok) return <Problem fault={found.error} what="the repositories" />;
  return (
    <>
      <Refresh on={["repositories"]} at={at} />
      {found.value.repositories.length ? <Repositories of={found.value} alone /> : <Empty title="There is no repository yet" />}
    </>
  );
}
