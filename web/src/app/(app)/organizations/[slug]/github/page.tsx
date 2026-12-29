import type { Metadata } from "next";
import type { Installations } from "@/api/sources";
import type { GithubApp } from "@/api/types";
import { Load } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { TableSkeleton } from "@/components/table/skeleton";
import { SignInAddress } from "@/features/github-app/address";
import { AppFacts, Unreachable, Unusable } from "@/features/github-app/app";
import { CreateApp } from "@/features/github-app/create";
import { Install } from "@/features/github-app/install";
import { NotInstalled } from "@/features/github-app/not-installed";
import { RemoveApp } from "@/features/github-app/remove";
import { OrganizationPage } from "@/features/organization/page";
import { ReasonField } from "@/features/organization/reason";
import { CREATE_REFUSAL } from "@/lib/github-app";
import { read, required } from "@/server/controller";
import { organization, standing, tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "GitHub" };

export default async function OrganizationGithubPage({ params }: PageProps<"/organizations/[slug]/github">) {
  const { slug } = await params;
  return (
    <OrganizationPage slug={slug} section="github" title="GitHub" facts="The App through which pushes and pull requests start runs, and results appear on commits." skeleton={<TableSkeleton label="Reading the GitHub App" rows={4} columns={2} />}>
      {() => Github({ slug })}
    </OrganizationPage>
  );
}

async function Github({ slug }: { slug: string }) {
  const [status, installations, { admin }, found] = await Promise.all([
    read<GithubApp>(`${tenantPath(slug)}/github/app`).then(required),
    read<Installations>(`${tenantPath(slug)}/github/installations`),
    standing(slug),
    organization(slug),
  ]);
  const kind = found.ok ? found.value.kind : "organization";
  return (
    <Load of={status} what="the GitHub App">
      {(view) => {
        const { app } = view;
        const own = app !== null && !app.shared;
        return (
          <>
            {admin && !view.webhook_reachable ? <Unreachable app={view} /> : null}
            {app && !app.usable ? <Unusable /> : null}
            {admin ? <ReasonField /> : null}
            {app ? (
              <>
                {admin ? (
                  installations.ok && !installations.value.installations.length && app.usable ? (
                    <NotInstalled slug={slug} app={app} />
                  ) : (
                  <Section title="Connected accounts">
                    <div className="flex flex-col gap-3 px-(--gutter) pb-4">
                      <p className="max-w-[72ch] text-muted-foreground">An owner of the account on GitHub installs the App there and chooses which repositories Sentinel may see. Here you choose which of them it builds.</p>
                      <Install organizations={[{ slug, kind, installations: installations.ok ? installations.value.installations : null }]} />
                    </div>
                  </Section>
                  )
                ) : null}
                <AppFacts app={view} />
                {view.sign_in_url ? <SignInAddress slug={slug} url={view.sign_in_url} /> : null}
                {app.shared ? <p className="max-w-[80ch] px-(--gutter) pb-4 text-muted-foreground">This App belongs to the whole Sentinel. Everybody who uses it sees its name and its owner on GitHub.</p> : null}
              </>
            ) : null}
            {own ? (
              admin ? <RemoveApp app={app} organization={slug} /> : null
            ) : (
              <Section title={app ? `An App of ${slug} alone` : `${slug} has no GitHub App yet`} id="create">
                <div className="flex max-w-140 flex-col gap-4 px-(--gutter) pb-6">
                  {view.can_create ? (
                    <>
                      <p className="text-muted-foreground">
                        {app ? "It takes the place of the shared one, and people sign in with it at an address of their own. " : ""}GitHub asks you to confirm the App and sends you back here. The controller keeps its keys.
                      </p>
                      <CreateApp organization={{ slug, kind }} />
                    </>
                  ) : (
                    <p className="text-muted-foreground">{CREATE_REFUSAL[view.create_refusal ?? "forbidden"]}</p>
                  )}
                </div>
              </Section>
            )}
          </>
        );
      }}
    </Load>
  );
}
