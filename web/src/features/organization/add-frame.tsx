import { notFound } from "next/navigation";
import type { ReactNode } from "react";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Segments } from "@/components/page/segments";
import { TopBar } from "@/components/shell/top-bar";
import { addRepositoriesHref, organizationHref } from "@/lib/places";
import { organization, standing } from "@/server/organizations";

/** The frame of the two ways to add a repository. Each is a page, so that it brings only its own script. */
export async function AddFrame({ slug, git = false, children }: { slug: string; git?: boolean; children: ReactNode }) {
  const [found, { admin }] = await Promise.all([organization(slug), standing(slug)]);
  if (found.ok && !admin) notFound();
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
      {found.ok ? children : <Problem fault={found.error} what={`the organization ${slug}`} />}
    </>
  );
}
