import type { Metadata } from "next";
import type { ReactNode } from "react";
import type { GithubApp } from "@/api/types";
import { CreateApp } from "@/features/github-app/create";
import { Install } from "@/features/github-app/install";
import { CREATE_REFUSAL, UNREACHABLE } from "@/lib/github-app";
import { read, session } from "@/server/controller";
import { Callout } from "@/ui/callout";
import { Load } from "@/ui/load";
import { Section } from "@/ui/section";

export const metadata: Metadata = { title: "GitHub App" };

export default async function GithubAppPage() {
  const [current, status] = await Promise.all([session(), read<GithubApp>("/api/v1/github/app")]);
  // The layout has shown why.
  if (!current.ok) return null;
  const { me, tenants } = current.value;
  return (
    <main id="main" className="mx-auto max-w-page px-4 pt-6 pb-10 lg:px-6">
      <h1 className="text-title">GitHub App</h1>
      <p className="mt-2 mb-7 max-w-prose text-quiet">
        Through its own GitHub App this deployment hears of pushes and pull requests, reads repositories and reports results on commits.
      </p>
      <Load of={status} what="the GitHub App">
        {(app) => (
          <>
            {me.super_admin && !app.webhook_reachable ? <Unreachable app={app} /> : null}
            {app.configured ? (
              <>
                <Section id="app" title="The App of this deployment">
                  <Facts app={app} />
                </Section>
                <Section
                  id="install"
                  title="Connect organizations"
                  lead="Install the App on the GitHub organization that belongs to one of yours. Only an owner on GitHub can. You choose there which repositories Sentinel may see."
                >
                  <Install organizations={tenants.filter(({ role }) => role === "admin")} />
                </Section>
              </>
            ) : app.can_create ? (
              <Section
                id="create"
                title="Create the App"
                lead="GitHub asks you to confirm the name, the permissions and the events, which Sentinel fills in. The App's keys go straight to the controller."
              >
                <CreateApp />
              </Section>
            ) : (
              <Callout title="This deployment has no GitHub App yet">
                <p>{app.create_refusal ? CREATE_REFUSAL[app.create_refusal] : "A platform administrator creates it."}</p>
              </Callout>
            )}
          </>
        )}
      </Load>
    </main>
  );
}

function Unreachable({ app }: { app: GithubApp }) {
  return (
    <Callout tone="warn" className="mb-7" title="GitHub cannot reach this controller">
      <p className="max-w-prose">
        Pushes and pull requests start no runs, because {app.reason ? UNREACHABLE[app.reason] : "GitHub cannot deliver events to it"}. Results still appear on
        commits, and runs can be started from the command line. To change it, make{" "}
        <code className="font-mono text-small break-all">{app.webhook_url ?? "the controller"}</code> reachable over HTTPS from the internet
        {app.configured ? ", then turn the webhook on in the App's settings on GitHub" : " before you create the App"}.
      </p>
    </Callout>
  );
}

function Facts({ app: { app, source, webhook_url } }: { app: GithubApp }) {
  const name = app?.name ?? `App ${app?.id}`;
  return (
    <dl className="space-y-3">
      <Fact label="Name">
        {app?.html_url ? (
          <a href={app.html_url} className="underline">
            {name}
          </a>
        ) : (
          name
        )}
      </Fact>
      {app?.owner ? <Fact label="Owner on GitHub">{app.owner}</Fact> : null}
      <Fact label="Configured by">{source === "files" ? "Files on the controller's host" : "This page"}</Fact>
      {webhook_url ? (
        <Fact label="Events go to">
          <code className="font-mono text-small break-all">{webhook_url}</code>
        </Fact>
      ) : null}
    </dl>
  );
}

const Fact = ({ label, children }: { label: string; children: ReactNode }) => (
  <div className="gap-x-8 sm:grid sm:grid-cols-[8rem_minmax(0,1fr)]">
    <dt className="text-quiet max-sm:text-small">{label}</dt>
    <dd className="min-w-0 break-words">{children}</dd>
  </div>
);
