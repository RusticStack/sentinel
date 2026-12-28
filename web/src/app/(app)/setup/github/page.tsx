import type { Metadata } from "next";
import { redirect } from "next/navigation";
import type { Installations } from "@/api/sources";
import type { GithubApp } from "@/api/types";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Wizard } from "@/components/page/wizard";
import { TopBar } from "@/components/shell/top-bar";
import { Link } from "@/components/ui/link";
import { AppFacts, Unreachable, Unusable } from "@/features/github-app/app";
import { CreateApp } from "@/features/github-app/create";
import { type Connectable, Install } from "@/features/github-app/install";
import { RemoveApp } from "@/features/github-app/remove";
import { STEPS } from "@/features/github-app/steps";
import { CREATE_REFUSAL } from "@/lib/github-app";
import { organizationHref } from "@/lib/places";
import { read, session } from "@/server/controller";
import { tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Connect GitHub" };

/** Organizations whose connections are looked up. The others are offered without them. */
const LOOKED_UP = 20;

/** The shared App, for platform administrators. GitHub's answers lead back here too, so others are shown on to their organization. */
export default async function GithubAppPage() {
  const current = await session();
  // The layout has shown why.
  if (!current.ok) return null;
  const { me, tenants } = current.value;
  const mine = tenants.filter(({ role }) => role === "admin");
  if (!me.super_admin) {
    if (mine.length === 1) redirect(organizationHref(mine[0]!.slug, "github"));
    return <Choose slugs={mine.map(({ slug }) => slug)} />;
  }
  const status = await read<GithubApp>("/api/v1/github/app");
  return (
    <>
      <TopBar page="Connect GitHub" />
      {status.ok ? (
        <>
          {status.value.webhook_reachable ? null : <Unreachable app={status.value} />}
          {status.value.app ? (
            <>
              {status.value.app.usable ? null : <Unusable />}
              <Wizard steps={STEPS} at={1} title="Install it on your organization" lead="Only an owner of the organization on GitHub can. You choose there which repositories Sentinel may see, and here which of them it builds.">
                <Install organizations={await connectable(mine)} />
              </Wizard>
              <AppFacts app={status.value} />
              <p className="max-w-[80ch] px-(--gutter) pb-4 text-muted-foreground">Every organization without an App of its own uses this one. Everybody who uses it sees its name and its owner on GitHub.</p>
              <RemoveApp app={status.value.app} />
            </>
          ) : status.value.can_create ? (
            <Wizard
              steps={STEPS}
              at={0}
              title="Create the App that organizations share"
              lead={
                <>
                  Every organization without an App of its own uses it, and everybody who uses it sees its name and its owner on GitHub. Where they should not, give each organization its own instead, on its page{" "}
                  <Link href="/organizations" className="text-foreground underline decoration-line-strong hover:decoration-current">
                    GitHub
                  </Link>
                  .
                </>
              }
            >
              <CreateApp />
            </Wizard>
          ) : (
            <PageHead title="There is no shared GitHub App yet" facts={CREATE_REFUSAL[status.value.create_refusal ?? "forbidden"]} />
          )}
        </>
      ) : (
        <>
          <PageHead title="Connect GitHub" />
          <Problem fault={status.error} what="the GitHub App" />
        </>
      )}
    </>
  );
}

function Choose({ slugs }: { slugs: string[] }) {
  return (
    <>
      <TopBar page="Connect GitHub" />
      <PageHead title="Connect GitHub" facts={slugs.length ? "Each organization is connected on its own page." : "You administer no organization. Ask an administrator of yours to connect it."} />
      <ul className="border-t">
        {slugs.map((slug) => (
          <li key={slug} className="border-b">
            <Link href={organizationHref(slug, "github")} className="flex min-h-10 items-center px-(--gutter) hover:bg-well">
              {slug}
            </Link>
          </li>
        ))}
      </ul>
    </>
  );
}

async function connectable(tenants: { slug: string; kind: Connectable["kind"] }[]): Promise<Connectable[]> {
  const found = await Promise.all(tenants.slice(0, LOOKED_UP).map(({ slug }) => read<Installations>(`${tenantPath(slug)}/github/installations`)));
  return tenants.map(({ slug, kind }, i) => {
    const each = found[i];
    return { slug, kind, installations: each?.ok ? each.value.installations : null };
  });
}
