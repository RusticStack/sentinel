import type { Metadata } from "next";
import type { ReactNode } from "react";
import type { RunnerMode } from "@/api/administration";
import type { Workflows } from "@/api/sources";
import { WithRail } from "@/components/page/layouts";
import { Load, Problem } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { CopyButton } from "@/components/run/copy-button";
import { TableSkeleton } from "@/components/table/skeleton";
import { CheckIcon, XIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { MoveJobs } from "@/features/organization/move-jobs";
import { OrganizationPage } from "@/features/organization/page";
import { RunnerSwitch } from "@/features/organization/runner";
import { WorkflowRepository } from "@/features/organization/workflow-repository";
import { permissions, sizeOf } from "@/features/organization/runner-words";
import { platformHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { syncOf } from "@/server/exchange";
import { repositoryPath, standing, tenantPath } from "@/server/organizations";
import { Soon } from "@/server/soon";

export const metadata: Metadata = { title: "Runners for GitHub Actions" };

export default async function RunnerPage({ params, searchParams }: PageProps<"/organizations/[slug]/runner">) {
  const [{ slug }, { repo }] = await Promise.all([params, searchParams]);
  return (
    <OrganizationPage
      slug={slug}
      section="runner"
      title="Runners for GitHub Actions"
      facts="GitHub goes on deciding what runs. Each job gets a clean machine on one of your workers, which is thrown away afterwards."
      skeleton={<TableSkeleton label="Reading whether it is on" rows={4} columns={2} />}
    >
      {() => Runner({ slug, repo: typeof repo === "string" ? repo : null })}
    </OrganizationPage>
  );
}

async function Runner({ slug, repo }: { slug: string; repo: string | null }) {
  const [mode, { admin, platform }] = await Promise.all([read<RunnerMode>(`${tenantPath(slug)}/runner-mode`).then(required), standing(slug)]);
  return (
    <Load of={mode} what="whether it is on">
      {({ enabled, classes, missing }) => (
        <WithRail rail={<Rail classes={classes} enabled={enabled} />}>
          <RunnerSwitch slug={slug} enabled={enabled} admin={admin} />
          {enabled && classes.length && !missing.length ? null : (
            <ul aria-label="What it needs" className="border-t">
              <Need met={classes.length > 0} title="Labels to name in a workflow">
                {classes.length ? (
                  "Offered by this deployment, at the right."
                ) : platform ? (
                  <>
                    None is offered yet.{" "}
                    <Link href={platformHref("servers")} className="text-foreground underline decoration-line-strong hover:decoration-current">
                      Add one
                    </Link>
                  </>
                ) : (
                  "None is offered yet. A platform administrator adds them."
                )}
              </Need>
              <Need met={!missing.length} title="Permissions of the GitHub App">
                {missing.length ? `Missing: ${permissions(missing)}. Grant them on GitHub${enabled ? ", or jobs will not come here" : ""}.` : "Granted."}
              </Need>
              <Need title="A private repository">Others are never served: anybody could open a pull request there and run code on your workers.</Need>
            </ul>
          )}
          {admin && classes.length ? <Soon fallback={null}>{() => Move({ slug, repo })}</Soon> : null}
        </WithRail>
      )}
    </Load>
  );
}

/** `met` is left out where only the change itself finds out. */
const Need = ({ met, title, children }: { met?: boolean; title: string; children: ReactNode }) => (
  <li className="flex items-start gap-2.5 px-(--gutter) py-2.5 not-first:border-t">
    {met === undefined ? <span aria-hidden className="mx-1.5 mt-2 size-1 shrink-0 rounded-full bg-faint" /> : met ? <CheckIcon className="mt-0.5 size-4 text-pass" /> : <XIcon className="mt-0.5 size-4 text-fail" />}
    <div className="max-w-[72ch]">
      <p>{title}</p>
      <p className="text-muted-foreground">{children}</p>
    </div>
  </li>
);

function Rail({ classes, enabled }: { classes: string[]; enabled: boolean }) {
  return (
    <>
      <Section title="Labels">
        {classes.length ? (
          <>
            <ul className="flex flex-col gap-2.5 px-(--gutter)">
              {classes.map((label) => (
                <li key={label} className="flex items-center justify-between gap-3">
                  <span className="min-w-0">
                    <code className="block font-mono text-xs break-words">{label}</code>
                    <span className="text-xs text-muted-foreground">{sizeOf(label)}</span>
                  </span>
                  <CopyButton text={label} size="sm" variant="ghost" className="-mr-2.5">
                    Copy<span className="sr-only"> {label}</span>
                  </CopyButton>
                </li>
              ))}
            </ul>
            <p className="px-(--gutter) pt-3 pb-2 text-muted-foreground">One line of a workflow file sends a job here{enabled ? "" : " once this is on"}:</p>
            <div className="px-(--gutter) pb-4">
              <pre tabIndex={0} role="region" aria-label="Example" className="overflow-x-auto rounded-md border bg-well px-3 py-2.5 font-mono text-xs leading-5">
                {`runs-on: ${classes[0]}`}
              </pre>
            </div>
          </>
        ) : (
          <p className="px-(--gutter) pb-4 text-muted-foreground">None is offered yet, so no job would come here.</p>
        )}
      </Section>
      <Section title="Keep in mind">
        <ul className="flex list-disc flex-col gap-2 px-(--gutter) pb-4 pl-[calc(var(--gutter)+1rem)] text-muted-foreground marker:text-faint">
          <li>Logs, artifacts and secrets of these jobs stay at GitHub. They are no runs of Sentinel.</li>
          <li>Use the label alone: GitHub gives a job to any runner with a fitting one.</li>
          <li>If the Actions settings of a private repository let forks run workflows, their code runs on your workers too.</li>
        </ul>
      </Section>
    </>
  );
}

async function Move({ slug, repo }: { slug: string; repo: string | null }) {
  const sync = await syncOf(slug);
  // Only repositories that came through the GitHub App have workflows.
  const names = sync ? [...sync.of.keys()].sort() : [];
  if (!names.length) return null;
  const chosen = repo && names.includes(repo) ? repo : names.length === 1 ? names[0]! : null;
  return (
    <Section title="Move jobs here">
      <div className="flex flex-col gap-3 px-(--gutter) pb-4">
        <p className="max-w-[72ch] text-muted-foreground">Sentinel reads the workflows of a repository, says which jobs can move, and opens the pull request that changes their labels. To move one back, change its label back.</p>
        <WorkflowRepository slug={slug} names={names} chosen={chosen} />
      </div>
      {chosen ? (
        <Soon key={chosen} fallback={<TableSkeleton label={`Reading the workflows of ${chosen}`} rows={5} columns={3} />}>{() => Jobs({ slug, repo: chosen })}</Soon>
      ) : null}
    </Section>
  );
}

async function Jobs({ slug, repo }: { slug: string; repo: string }) {
  const found = await read<Workflows>(`${repositoryPath(slug, repo)}/workflows`);
  if (!found.ok) return <Problem fault={found.error} what={`the workflows of ${repo}`} />;
  return <MoveJobs key={found.value.commit} slug={slug} repo={repo} of={found.value} />;
}
