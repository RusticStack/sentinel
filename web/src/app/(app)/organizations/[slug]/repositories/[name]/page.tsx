import type { Metadata } from "next";
import { type ReactNode, Suspense } from "react";
import type { Fault } from "@/api/loaded";
import type { RepositoryGrants } from "@/api/administration";
import type { BoundSource, Deliveries, Installations, PipelineState, Source } from "@/api/sources";
import { Problem, sentence } from "@/components/page/load";
import { WithRail } from "@/components/page/layouts";
import { PageHead } from "@/components/page/page-head";
import { Fact, Facts, Section } from "@/components/page/section";
import { Note } from "@/components/page/signed-out";
import { Refresh } from "@/components/shell/changes";
import { TopBar } from "@/components/shell/top-bar";
import { StateGlyph } from "@/components/state";
import { TableSkeleton } from "@/components/table/skeleton";
import { Ago } from "@/components/time/elapsed";
import { buttonVariants } from "@/components/ui/button";
import { TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { DeliveryTable } from "@/features/organization/deliveries";
import { FirstPipeline } from "@/features/organization/first-pipeline";
import { ReasonField } from "@/features/organization/reason";
import { AccessTable, GiveAccess } from "@/features/organization/repository-access";
import { Health, HealthSkeleton } from "@/features/organization/repository-health";
import { linksOf } from "@/features/organization/repository-links";
import { SourceActions } from "@/features/organization/source-actions";
import { every, place, refsSentence } from "@/features/organization/source-words";
import { addRepositoriesHref, organizationHref } from "@/lib/places";
import { count } from "@/lib/format";
import { feedHref, runHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { syncOf } from "@/server/exchange";
import { readAll } from "@/server/pages";
import { membersOf, organization, repositoryPath, standing, tenantPath } from "@/server/organizations";

export async function generateMetadata({ params }: PageProps<"/organizations/[slug]/repositories/[name]">): Promise<Metadata> {
  return { title: decodeURIComponent((await params).name) };
}

/** Events shown. Older ones have their run in the list of runs. */
const SHOWN = 20;

export default async function RepositoryPage({ params }: PageProps<"/organizations/[slug]/repositories/[name]">) {
  const { slug, name: raw } = await params;
  const name = decodeURIComponent(raw);
  const { admin, platform } = await standing(slug);
  const found = await required(await read<Source>(`${repositoryPath(slug, name)}/source`));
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
      {source ? <Trouble source={source} slug={slug} admin={admin} /> : null}
      <PageHead title={name} facts={source ? <Origin source={source} /> : found.ok ? "Not connected to a Git server. Runs start only by hand, from a public address." : null} />
      <Suspense fallback={<HealthSkeleton />}>
        <Health slug={slug} name={name} />
      </Suspense>
      <Suspense fallback={null}>
        <Refused slug={slug} name={name} admin={admin} />
      </Suspense>
      <WithRail
        rail={
          <>
            <Section title="Source">
              {source ? (
                <>
                  <SourceFacts source={source} />
                  {admin && (source.kind === "git" || !source.revoked) ? <SourceActions key={source.version} slug={slug} name={name} source={source} /> : null}
                </>
              ) : found.ok ? (
                <p className="px-(--gutter) pb-4 text-muted-foreground">None.{admin ? " A repository with a source is added under a name of its own." : ""}</p>
              ) : (
                <Broken fault={found.error} what={`where the code of ${name} comes from`} />
              )}
            </Section>
            <Section title="More about it">
              <ul className="flex flex-col gap-2 px-(--gutter) pb-4">
                {linksOf(slug, name, admin).slice(1).map(({ label, href }) => (
                  <li key={label}>
                    <Link href={href} className="text-muted-foreground hover:text-foreground hover:underline">
                      {label}
                    </Link>
                  </li>
                ))}
              </ul>
            </Section>
          </>
        }
      >
        {admin && source && !source.revoked ? (
          <Section title="Pipeline">
            <Suspense fallback={<Waiting>Reading the default branch…</Waiting>}>
              <Pipeline slug={slug} name={name} platform={platform} />
            </Suspense>
          </Section>
        ) : null}
        {source ? (
          <Section title="Pushes and pull requests">
            <Suspense fallback={<TableSkeleton label="Reading what came" rows={5} columns={4} />}>
              <Arrived slug={slug} name={name} />
            </Suspense>
          </Section>
        ) : null}
        {admin ? (
          <Suspense fallback={null}>
            <Access slug={slug} name={name} />
          </Suspense>
        ) : null}
      </WithRail>
    </>
  );
}

/** A failure under a section's heading, whose lines are enough. */
const Broken = (props: { fault: Fault; what: string }) => (
  <div className="px-(--gutter) pb-5">
    <Problem inside {...props} />
  </div>
);

const Waiting = ({ children }: { children: string }) => (
  <div role="status" className="px-(--gutter) pb-5">
    <span className="sr-only">{children}</span>
    <Skeleton className="h-3.5 w-72 max-w-full" />
  </div>
);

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

/** Why nothing starts, above everything else. */
function Trouble({ source, slug, admin }: { source: BoundSource; slug: string; admin: boolean }) {
  const strong = (text: string) => <strong className="font-medium text-foreground">{text}</strong>;
  if (source.removed === "access_lost") {
    return <Note warn>{strong("GitHub no longer shows this repository to the App.")} Nothing builds until its owner gives access back or takes it out of the archive. Then it goes on by itself.</Note>;
  }
  if (source.revoked) {
    return (
      <Note>
        {strong("This repository was removed.")} Its runs stay readable, and nothing starts new ones.{" "}
        {!admin ? null : source.kind === "github" ? (
          <Link href={addRepositoriesHref(slug)} className="text-foreground underline decoration-line-strong">
            Add it again
          </Link>
        ) : (
          "Connect it again to go on."
        )}
      </Note>
    );
  }
  if (source.polling?.failures) {
    return (
      <Note warn>
        {strong("Sentinel cannot read this repository.")} {source.polling.last_error ? `The last ${source.polling.failures === 1 ? "try" : `${source.polling.failures} tries`} failed: ${source.polling.last_error}. ` : ""}Pushes start no runs until this works. It keeps trying.
      </Note>
    );
  }
  return null;
}

/** What GitHub did not take of late, and what its installation lacks where that is why. */
async function Refused({ slug, name, admin }: { slug: string; name: string; admin: boolean }) {
  const sync = await syncOf(slug);
  const of = sync?.of.get(name);
  if (!sync || !of?.refused) return null;
  const refusals = sync.refusals.filter(({ repository }) => repository.id === of.id);
  const found = admin ? await read<Installations>(`${tenantPath(slug)}/github/installations`) : null;
  const lacking = found?.ok ? found.value.installations.filter(({ missing }) => missing.length) : [];
  const strong = "font-medium text-foreground";
  const link = "text-foreground underline decoration-line-strong hover:decoration-current";
  const named = ({ run, check }: (typeof refusals)[number]) =>
    run ? (
      <Link href={runHref(run)} className={link}>
        {check}
      </Link>
    ) : (
      <span className="text-foreground">{check}</span>
    );
  const [only] = of.refused === 1 ? refusals : [];
  return (
    <div id="refused" className="flex items-start gap-2.5 border-t bg-warn-tint px-(--gutter) py-3 text-muted-foreground">
      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
      <div className="max-w-[96ch] min-w-0">
        <p className="break-words">
          {only ? (
            <>
              <strong className={strong}>GitHub refused a result</strong> <Ago ms={only.at_ms} />, {named(only)}: {sentence(only.reason)}{" "}
            </>
          ) : (
            <>
              <strong className={strong}>
                GitHub refused {count(of.refused, "result")} in the last 24 hours{of.last_refused_ms ? <>, the last one <Ago ms={of.last_refused_ms} /></> : null}.
              </strong>{" "}
            </>
          )}
          The commit there may lack its check or show an older one; the run here is right.{" "}
          {lacking.length ? (
            <>
              The App lacks {lacking.flatMap(({ missing }) => missing).filter((each, i, all) => all.indexOf(each) === i).join(", ")}:{" "}
              <a href={lacking[0]!.settings_url} className={link}>
                accept it on GitHub
              </a>
              , and results are sent again within the hour.
            </>
          ) : refusals.length ? null : (
            <>
              <Link href={feedHref({ repo: `${slug}/${name}` })} className={link}>
                Compare its runs
              </Link>{" "}
              with the commits on GitHub.
            </>
          )}
        </p>
        {!only && refusals.length ? (
          <ul aria-label="Refused results" className="mt-2 flex flex-col gap-1">
            {refusals.map((each) => (
              <li key={`${each.at_ms} ${each.run} ${each.job} ${each.check}`} className="break-words">
                {named(each)}, <Ago ms={each.at_ms} />: {sentence(each.reason)}
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </div>
  );
}

function SourceFacts({ source: { kind, remote, polling, hook_token_ms, allowed_refs, pipeline_path, trust_pinned, revoked } }: { source: BoundSource }) {
  return (
    <Facts>
      <Fact label="From">{kind === "github" ? "GitHub" : remote.startsWith("ssh:") ? "Git over SSH" : "Git over HTTPS"}</Fact>
      {revoked ? null : (
        <Fact label="Runs start">
          {[kind === "github" ? "On events from GitHub" : "", hook_token_ms ? "On the Git server's hook" : "", polling ? `After a look every ${every(polling.interval_ms)}` : ""].filter(Boolean).map((way) => (
            <span key={way} className="block">
              {way}
            </span>
          ))}
          {kind === "git" && !hook_token_ms && !polling ? <span className="text-warn">Only by hand</span> : null}
        </Fact>
      )}
      {polling && !revoked ? <Fact label="Looks at">{refsSentence(polling.refs)}</Fact> : null}
      {hook_token_ms ? (
        <Fact label="Hook token made">
          <Ago ms={hook_token_ms} />
        </Fact>
      ) : null}
      <Fact label="May build">{refsSentence(allowed_refs)}</Fact>
      <Fact label="Pipeline file" mono>
        {pipeline_path}
      </Fact>
      {kind === "git" ? <Fact label="Server identity">{trust_pinned ? "Pinned" : "Public certificate"}</Fact> : null}
    </Facts>
  );
}

async function Pipeline({ slug, name, platform }: { slug: string; name: string; platform: boolean }) {
  const found = await read<PipelineState>(`${repositoryPath(slug, name)}/pipeline`);
  if (!found.ok) return <Broken fault={found.error} what="the pipeline" />;
  const { state, path, branch, commit, error, pipelines } = found.value;
  const at = (
    <>
      <code className="font-mono text-xs text-foreground">{path}</code> on {branch}
    </>
  );
  if (state === "empty") return <Said>The repository has no commit yet. After the first one, this page offers a pipeline that fits it.</Said>;
  if (state === "missing") {
    return (
      <>
        <Said>There is no {at} yet, so nothing runs. This one fits what is in the repository, and you can change it here.</Said>
        <FirstPipeline key={commit} slug={slug} name={name} platform={platform} of={found.value} />
      </>
    );
  }
  if (state === "invalid") {
    return (
      <div className="px-(--gutter) pb-5">
        <p className="flex items-start gap-2.5">
          <StateGlyph state="failed" size={16} className="mt-0.5" />
          <span className="text-muted-foreground">
            <span className="font-medium text-fail">Does not compile.</span> {at} starts no runs until this is corrected:
          </span>
        </p>
        <pre className="mt-3 rounded-md border bg-well px-3 py-2.5 font-mono text-xs leading-5 wrap-anywhere whitespace-pre-wrap">
          {error?.line ? `line ${error.line}: ` : ""}
          {error?.message ?? "The controller gave no reason."}
        </pre>
      </div>
    );
  }
  const jobs = pipelines.reduce((sum, each) => sum + each.jobs.length, 0);
  return (
    <div className="px-(--gutter) pb-5">
      <p className="flex items-start gap-2.5">
        <StateGlyph state="passed" size={16} className="mt-0.5" />
        <span className="text-muted-foreground">
          {at} compiles: {jobs === 1 ? "1 job" : `${jobs} jobs`}
          {pipelines.length > 1 ? ` in ${pipelines.length} pipelines` : ""}.
        </span>
      </p>
      <dl className="mt-2 flex flex-col gap-1 pl-6.5">
        {pipelines.map((each, i) => (
          <div key={i} className="flex flex-wrap gap-x-3">
            {each.name ? <dt className="font-medium">{each.name}</dt> : null}
            <dd className="min-w-0 break-words">{each.jobs.join(", ")}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

const Said = ({ children }: { children: ReactNode }) => <p className="max-w-[72ch] px-(--gutter) pb-4 text-muted-foreground">{children}</p>;

async function Arrived({ slug, name }: { slug: string; name: string }) {
  const at = Date.now();
  const found = await read<Deliveries>(`${repositoryPath(slug, name)}/deliveries?limit=${SHOWN}`);
  if (!found.ok) return <Broken fault={found.error} what="what came for this repository" />;
  if (found.value.deliveries.length) return <DeliveryTable name={name} deliveries={found.value.deliveries} />;
  return (
    <>
      <Refresh on={["runs", "repositories"]} at={at} />
      <Said>Nothing has come yet. The next push shows up here, with what became of it.</Said>
    </>
  );
}

async function Access({ slug, name }: { slug: string; name: string }) {
  const [members, found, given] = await Promise.all([membersOf(slug), organization(slug), readAll(`${repositoryPath(slug, name)}/grants`, ({ grants }: RepositoryGrants) => grants)]);
  const open = members.ok ? members.value.members.filter(({ role, source }) => role !== "admin" && source === "app") : [];
  const github = found.ok && found.value.membership === "github";
  // A controller that cannot tell answers 404. Then nothing is claimed about who has access.
  const grants = given.ok ? given.value : null;
  return (
    <Section title="Who may use it" aside={members.ok && open.length ? <GiveAccess slug={slug} repository={name} members={open} complete={members.value.complete} grants={grants} /> : null}>
      <ReasonField />
      {members.ok ? (
        <Said>
          {github ? "What people may do here follows their permission on GitHub." : "Administrators may do everything here."}{" "}
          {open.length ? (github ? "Service accounts need access given one by one." : "Everybody else needs access given one by one.") : github ? "" : `Everybody in ${slug} is an administrator, so there is nobody to give access to.`}
        </Said>
      ) : (
        <Broken fault={members.error} what={`the members of ${slug}`} />
      )}
      {members.ok && grants ? <AccessTable slug={slug} repository={name} members={members.value.members} grants={grants} /> : null}
      {!given.ok && given.error.status !== 404 ? <Broken fault={given.error} what="who has access" /> : null}
    </Section>
  );
}
