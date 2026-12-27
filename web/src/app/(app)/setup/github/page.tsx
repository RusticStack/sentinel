import type { Metadata } from "next";
import type { Installations } from "@/api/sources";
import type { GithubApp } from "@/api/types";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Fact, Facts, Section } from "@/components/page/section";
import { Note } from "@/components/page/signed-out";
import { Wizard } from "@/components/page/wizard";
import { TopBar } from "@/components/shell/top-bar";
import { CreateApp } from "@/features/github-app/create";
import { type Connectable, Install } from "@/features/github-app/install";
import { STEPS } from "@/features/github-app/steps";
import { CREATE_REFUSAL, UNREACHABLE } from "@/lib/github-app";
import { read, session } from "@/server/controller";
import { tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Connect GitHub" };

/** Organizations whose connections are looked up. The others are offered without them. */
const LOOKED_UP = 20;

export default async function GithubAppPage() {
  const [current, status] = await Promise.all([session(), read<GithubApp>("/api/v1/github/app")]);
  // The layout has shown why.
  if (!current.ok) return null;
  const { me, tenants } = current.value;
  return (
    <>
      <TopBar page="Connect GitHub" />
      {status.ok ? (
        <>
          {me.super_admin && !status.value.webhook_reachable ? <Unreachable app={status.value} /> : null}
          {status.value.configured ? (
            <>
              <Wizard steps={STEPS} at={1} title="Install it on your organization" lead="Only an owner of the organization on GitHub can. You choose there which repositories Sentinel may see, and here which of them it builds.">
                <Install organizations={await connectable(tenants.filter(({ role }) => role === "admin"))} />
              </Wizard>
              <AppFacts app={status.value} />
            </>
          ) : status.value.can_create ? (
            <Wizard
              steps={STEPS}
              at={0}
              title="Create the GitHub App"
              lead="Through its own App this deployment hears of pushes and pull requests, reads repositories and reports results on commits. GitHub asks you to confirm the name, the permissions and the events. The App's keys go straight to the controller."
            >
              <CreateApp />
            </Wizard>
          ) : (
            <PageHead title="This deployment has no GitHub App yet" facts={status.value.create_refusal ? CREATE_REFUSAL[status.value.create_refusal] : "A platform administrator creates it."} />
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

async function connectable(tenants: { slug: string; kind: Connectable["kind"] }[]): Promise<Connectable[]> {
  const found = await Promise.all(tenants.slice(0, LOOKED_UP).map(({ slug }) => read<Installations>(`${tenantPath(slug)}/github/installations`)));
  return tenants.map(({ slug, kind }, i) => {
    const each = found[i];
    return { slug, kind, installations: each?.ok ? each.value.installations : null };
  });
}

const Unreachable = ({ app }: { app: GithubApp }) => (
  <Note warn>
    <strong className="font-medium text-foreground">GitHub cannot reach this controller</strong>, because {app.reason ? UNREACHABLE[app.reason] : "it cannot deliver events to it"}. Pushes and pull requests start no runs. Results still appear on commits,
    and runs can be started from the command line. To change it, make <code className="font-mono text-xs break-all text-foreground">{app.webhook_url ?? "the controller"}</code> reachable over HTTPS from the internet
    {app.configured ? ", then turn the webhook on in the App's settings on GitHub" : " before you create the App"}.
  </Note>
);

function AppFacts({ app: { app, source, webhook_url } }: { app: GithubApp }) {
  const name = app?.name ?? `App ${app?.id}`;
  return (
    <div className="max-w-140">
      <Section title="The App" id="app">
        <Facts>
          <Fact label="Name">
            {app?.html_url ? (
              <a href={app.html_url} className="underline decoration-line-strong hover:decoration-current">
                {name}
              </a>
            ) : (
              name
            )}
          </Fact>
          {app?.owner ? <Fact label="Owner on GitHub">{app.owner}</Fact> : null}
          <Fact label="Set up by">{source === "files" ? "Files on the controller's machine" : "This page"}</Fact>
          {webhook_url ? (
            <Fact label="Events go to" mono>
              {webhook_url}
            </Fact>
          ) : null}
        </Facts>
      </Section>
    </div>
  );
}
