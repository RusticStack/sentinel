import type { Metadata } from "next";
import { cache, Suspense } from "react";
import type { AllowedRepositories, Secret, SecretBinding, SecretBindings, Secrets } from "@/api/administration";
import { type Loaded, loaded } from "@/api/loaded";
import type { Source } from "@/api/sources";
import { WithRail } from "@/components/page/layouts";
import { Problem } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { StateGlyph } from "@/components/state";
import { TableSkeleton } from "@/components/table/skeleton";
import { Empty } from "@/components/ui/empty";
import { TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { OrganizationPage } from "@/features/organization/page";
import { secretPath } from "@/features/organization/secret-paths";
import { AddSecret, SecretScope, SecretTable, type SecretsView } from "@/features/organization/secrets";
import { repositoryHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { repositoriesOf, repositoryPath, standing, tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Secrets" };

/** Pages of 100 read for one list. */
const PAGES = 5;
/** Of so many of the organization's secrets it is read who may use them: each is a read of its own. */
const ASKED = 30;

async function all<T>(path: string, pick: (page: { next: string | null }) => T[]): Promise<Loaded<T[]>> {
  const found: T[] = [];
  let after: string | null = null;
  for (let i = 0; i < PAGES; i++) {
    const page: Loaded<{ next: string | null }> = await read(`${path}${path.includes("?") ? "&" : "?"}limit=100${after ? `&after=${encodeURIComponent(after)}` : ""}`);
    // Part of the list would pass for all of it.
    if (!page.ok) return page;
    found.push(...pick(page.value));
    after = page.value.next;
    if (!after) break;
  }
  return loaded(found);
}

/** Read once per page render: the button in the bar and the table ask for the same. */
const viewOf = cache(async (slug: string, repo: string | null): Promise<Loaded<SecretsView>> => {
  const base = tenantPath(slug);
  const of = repo ? `?repo=${encodeURIComponent(repo)}` : "";
  const [{ admin }, { repositories }] = await Promise.all([standing(slug), repositoriesOf(slug)]);
  const [secrets, bindings, shared] = await Promise.all([
    all<Secret>(`${base}/secrets${of}`, (page) => (page as Secrets).secrets),
    repo ? all<SecretBinding>(`${base}/secret-bindings${of}`, (page) => (page as SecretBindings).bindings) : loaded([]),
    // Only an administrator can read which the organization has.
    repo && admin ? all<Secret>(`${base}/secrets`, (page) => (page as Secrets).secrets) : loaded([]),
  ]);
  if (!secrets.ok) return secrets;
  if (!bindings.ok) return bindings;
  return loaded({ slug, repo, secrets: secrets.value, bindings: bindings.value, shared: shared.ok ? shared.value.filter(({ active }) => active) : [], repositories: repositories.map(({ name }) => name) });
});

export default async function SecretsPage({ params, searchParams }: PageProps<"/organizations/[slug]/secrets">) {
  const [{ slug }, { repo: asked }] = await Promise.all([params, searchParams]);
  const [{ admin }, { repositories }] = await Promise.all([standing(slug), repositoriesOf(slug)]);
  // Only administrators have the organization's own secrets; everybody else starts with a repository.
  const repo = (typeof asked === "string" && asked) || (admin ? null : (repositories[0]?.name ?? null));
  const any = admin || repo !== null;
  return (
    <OrganizationPage
      slug={slug}
      section="secrets"
      title="Secrets"
      facts="Values go in and never come out: not here, not over the API."
      actions={
        any ? (
          <Suspense fallback={null}>
            <Add slug={slug} repo={repo} />
          </Suspense>
        ) : null
      }
      skeleton={<TableSkeleton label="Reading the secrets" rows={6} columns={4} />}
    >
      {any ? (
        <>
          <div className="border-t px-(--gutter) py-3">
            <SecretScope slug={slug} repo={repo} repositories={repositories.map(({ name }) => name)} whole={admin} />
          </div>
          <WithRail rail={<Rules slug={slug} repo={repo} />}>
            <div className="-mt-px max-xl:-mb-px">
              <List slug={slug} repo={repo} />
            </div>
          </WithRail>
        </>
      ) : (
        <Empty title="You were given no repository yet" className="border-t">
          An administrator of {slug} gives access, repository by repository. Then you see here what its jobs can use.
        </Empty>
      )}
    </OrganizationPage>
  );
}

async function Add({ slug, repo }: { slug: string; repo: string | null }) {
  const view = await viewOf(slug, repo);
  return view.ok ? <AddSecret size="sm" {...view.value} /> : null;
}

async function List({ slug, repo }: { slug: string; repo: string | null }) {
  const view = await required(await viewOf(slug, repo));
  if (!view.ok) return <Problem fault={view.error} what={`the secrets of ${repo ?? slug}`} needs={repo ? `It takes the access to set the secrets of ${repo}. An administrator of ${slug} gives it.` : `It takes the role administrator in ${slug}.`} />;
  const own = repo ? [] : view.value.secrets.filter(({ active }) => active).slice(0, ASKED);
  const allowed = await Promise.all(own.map(({ name }) => read<AllowedRepositories>(secretPath(slug, name, null, "/allow"))));
  const given = Object.fromEntries(own.flatMap(({ name }, i) => {
    const found = allowed[i]!;
    return found.ok ? [[name, { names: found.value.repos.map((each) => each.name), more: found.value.next !== null }]] : [];
  }));
  return <SecretTable key={repo} {...view.value} given={given} />;
}

const RUNS: { runs: string; gets: boolean; because?: string }[] = [
  { runs: "Push, tag, merge queue", gets: true },
  { runs: "Pull request from a branch", gets: true },
  { runs: "Pull request from a fork", gets: false, because: "It never runs here at all." },
  { runs: "Started by hand or by an agent", gets: false, because: "Whoever starts it may have written the pipeline." },
  { runs: "On a schedule, or found by polling", gets: false, because: "Nothing proves where it came from." },
];

/** Which runs can get a secret at all, whatever the list says. */
function Rules({ slug, repo }: { slug: string; repo: string | null }) {
  return (
    <>
      <Section title="Which runs get secrets">
        <ul className="flex flex-col gap-2.5 px-(--gutter) pb-4">
          {RUNS.map(({ runs, gets, because }) => (
            <li key={runs} className="flex items-start gap-2.5">
              <StateGlyph state={gets ? "passed" : "skipped"} size={16} label={gets ? "Gets them" : "Never gets them"} className="mt-0.5" />
              <span className="min-w-0">
                {runs}
                {because ? <span className="block text-xs text-muted-foreground">{because}</span> : null}
              </span>
            </li>
          ))}
        </ul>
        {repo ? (
          <Suspense fallback={null}>
            <Polled slug={slug} repo={repo} />
          </Suspense>
        ) : null}
      </Section>
      <Section title="Keep in mind">
        <ul className="flex list-disc flex-col gap-2 pr-(--gutter) pb-4 pl-[calc(var(--gutter)+1rem)] text-muted-foreground marker:text-faint">
          <li>Whoever can push to a branch that may build can write a pipeline that uses its secrets.</li>
          <li>In logs a value is replaced by ***. A program that prints half of it is not caught.</li>
          <li>If one leaked, replace it where it was issued first, then here.</li>
        </ul>
      </Section>
    </>
  );
}

/** A repository that nothing reports pushes of has only runs that get no secret, however many are set. */
async function Polled({ slug, repo }: { slug: string; repo: string }) {
  const found = await read<Source>(`${repositoryPath(slug, repo)}/source`);
  if (!found.ok || !found.value.bound || found.value.kind === "github" || found.value.hook_token_ms) return null;
  return (
    <p className="mx-(--gutter) mb-4 flex items-start gap-2.5 rounded-md bg-warn-tint px-3 py-2.5">
      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
      <span>
        No run of {repo} gets a secret now: its Git server reports no pushes.{" "}
        <Link href={repositoryHref(slug, repo)} className="underline decoration-line-strong hover:decoration-current">
          Set up a hook
        </Link>
      </span>
    </p>
  );
}
