import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import type { GithubRepositories as Shown, Installations } from "@/api/sources";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Segments } from "@/components/page/segments";
import { TopBar } from "@/components/shell/top-bar";
import { TableSkeleton } from "@/components/table/skeleton";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { GitRepository } from "@/features/organization/git-repository";
import { GithubRepositories } from "@/features/organization/github-repositories";
import { addRepositoriesHref, organizationHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { organization, standing, tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Add repositories" };

export default async function AddRepositoriesPage({ params, searchParams }: PageProps<"/organizations/[slug]/repositories/add">) {
  const [{ slug }, { from }] = await Promise.all([params, searchParams]);
  const [found, { admin, platform }] = await Promise.all([organization(slug), standing(slug)]);
  if (found.ok && !admin) notFound();
  const git = from === "git";
  return (
    <>
      <TopBar
        trail={[
          { label: slug, href: organizationHref(slug) },
          { label: "Repositories", href: organizationHref(slug, "repositories") },
        ]}
        page="Add"
      />
      <PageHead title={`Add repositories to ${slug}`} facts={git ? "From any server that Git can read over HTTPS or SSH." : "The ones GitHub shows this deployment's App, the newest push first."} />
      <div className="flex px-(--gutter) pb-4">
        <Segments
          label="Where the repository is"
          segments={[
            { label: "GitHub", href: addRepositoriesHref(slug), current: !git },
            { label: "Another Git server", href: addRepositoriesHref(slug, "git"), current: git },
          ]}
        />
      </div>
      {!found.ok ? (
        <Problem fault={found.error} what={`the organization ${slug}`} />
      ) : git ? (
        <GitRepository slug={slug} platform={platform} />
      ) : (
        <Suspense fallback={<TableSkeleton label="Asking GitHub for its repositories" rows={8} columns={3} />}>
          <FromGithub slug={slug} />
        </Suspense>
      )}
    </>
  );
}

async function FromGithub({ slug }: { slug: string }) {
  const path = `${tenantPath(slug)}/github`;
  const [installations, repositories] = await Promise.all([read<Installations>(`${path}/installations`).then(required), read<Shown>(`${path}/repositories`)]);
  if (!installations.ok) return <Problem fault={installations.error} what={`the connections of ${slug} to GitHub`} />;
  const { installations: connected } = installations.value;
  if (!connected.length) {
    return (
      <Empty
        className="border-t"
        title={`${slug} is not connected to GitHub`}
        action={
          <Link href="/setup/github" className={buttonVariants({ variant: "primary" })}>
            Connect GitHub
          </Link>
        }
      >
        An owner of the organization on GitHub installs this deployment&apos;s App there. Then its repositories are listed here.
      </Empty>
    );
  }
  return (
    <>
      {repositories.ok ? null : <Problem fault={repositories.error} what="the repositories on GitHub" />}
      {repositories.ok && repositories.value.truncated ? <p className="border-t px-(--gutter) py-2.5 text-warn">GitHub shows more repositories than fit here, so some are missing from this list.</p> : null}
      {repositories.ok ? <GithubRepositories slug={slug} installations={connected} repositories={repositories.value.repositories} /> : null}
    </>
  );
}
