import type { Metadata } from "next";
import { Suspense } from "react";
import type { BoundSource } from "@/api/sources";
import { PageHead } from "@/components/page/page-head";
import { TopBar } from "@/components/shell/top-bar";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { Health, HealthSkeleton } from "@/features/organization/repository-health";
import { RepositorySettings, sourceOf } from "@/features/organization/repository-settings";
import { place } from "@/features/organization/source-words";
import { organizationHref } from "@/lib/places";
import { feedHref } from "@/lib/routes";

export async function generateMetadata({ params }: PageProps<"/organizations/[slug]/repositories/[name]">): Promise<Metadata> {
  return { title: decodeURIComponent((await params).name) };
}

export default async function RepositoryPage({ params }: PageProps<"/organizations/[slug]/repositories/[name]">) {
  const { slug, name: raw } = await params;
  const name = decodeURIComponent(raw);
  const found = await sourceOf(slug, name);
  const source = found.ok && found.value.bound ? found.value : null;
  return (
    <>
      <TopBar
        trail={[
          { label: slug, href: organizationHref(slug) },
          { label: "Repositories", href: organizationHref(slug, "repositories") },
        ]}
        page={name}
      >
        <Link href={feedHref({ repo: `${slug}/${name}` })} className={buttonVariants({ size: "sm" })}>
          Runs
        </Link>
      </TopBar>
      <PageHead title={name} facts={source ? <Origin source={source} /> : found.ok ? "Not connected to a Git server. Runs start only by hand, from a public address." : null} />
      <Suspense fallback={<HealthSkeleton />}>
        <Health slug={slug} name={name} />
      </Suspense>
      <RepositorySettings slug={slug} name={name} />
    </>
  );
}

function Origin({ source }: { source: BoundSource }) {
  const where = place(source);
  return source.kind === "github" ? (
    <a href={`https://${where}`} className="break-all underline decoration-line-strong hover:text-foreground">
      {where}
    </a>
  ) : (
    <span className="break-all">{where}</span>
  );
}
