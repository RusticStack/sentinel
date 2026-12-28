import type { Metadata } from "next";
import { Suspense } from "react";
import type { GithubRepositories as Shown, Installations } from "@/api/sources";
import { Problem } from "@/components/page/load";
import { TableSkeleton } from "@/components/table/skeleton";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { AddFrame } from "@/features/organization/add-frame";
import { GithubRepositories } from "@/features/organization/github-repositories";
import { organizationHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Add repositories" };

export default async function AddRepositoriesPage({ params }: PageProps<"/organizations/[slug]/add-repositories">) {
  const { slug } = await params;
  return (
    <AddFrame slug={slug}>
      <Suspense fallback={<TableSkeleton label="Asking GitHub for its repositories" rows={8} columns={3} />}>
        <FromGithub slug={slug} />
      </Suspense>
    </AddFrame>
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
          <Link href={organizationHref(slug, "github")} className={buttonVariants({ variant: "primary" })}>
            Connect GitHub
          </Link>
        }
      >
        An owner of the organization on GitHub installs its App there. Then its repositories are listed here.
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
