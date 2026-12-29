import type { Route } from "next";
import type { ReactNode } from "react";
import type { Work } from "@/api/aggregate";
import type { Installations, PipelineState } from "@/api/sources";
import type { GithubApp, RepositorySummary, Tenant } from "@/api/types";
import { PageHead } from "@/components/page/page-head";
import { Refresh } from "@/components/shell/changes";
import { StateGlyph } from "@/components/state";
import { At } from "@/components/time/elapsed";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { outcomeOf } from "@/features/organization/source-words";
import { standingOf } from "@/features/workers/machines";
import { addRepositoriesHref, organizationHref, workerHref, workersHref } from "@/lib/places";
import { namedRepositoryHref, repositoryHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { read } from "@/server/controller";
import { repositoryPath, tenantPath } from "@/server/organizations";
import { capital, inWords } from "@/lib/in-words";
import { machinesOf } from "./needs";
import { Soon } from "@/server/soon";

type Place = { say: string; href: Route };
interface Step {
  title: string;
  done: boolean;
  says: ReactNode;
  /** What does it, and another way. Null when somebody else has to. */
  act: Place | null;
  or?: Place;
}

/** Repositories whose default branch is looked at for a pipeline. */
const LOOKED_AT = 3;

/** The overview of a deployment, or an organization, in which nothing has run yet: what is left before the first run. */
export async function FirstSteps({ work, tenants, platform, at }: { work: Work; /** The ones that the page is about. */ tenants: Tenant[]; platform: boolean; /** When it was read. */ at: number }) {
  // A shared organization before somebody's own namespace.
  const own = tenants.filter(({ role }) => role === "admin").sort((a, b) => Number(a.kind === "personal") - Number(b.kind === "personal"))[0]?.slug ?? null;
  const github = own ? await read<GithubApp>(`${tenantPath(own)}/github/app`) : null;
  const installations = own && github?.ok && github.value.app ? await read<Installations>(`${tenantPath(own)}/github/installations`) : null;
  const uninstalled = installations?.ok === true && !installations.value.installations.length;
  const summaries = work.repositories?.ok ? work.repositories.value.repositories : [];
  const repositories = summaries.map(({ repository }) => repository);
  const came = summaries.find(({ unstarted }) => unstarted);
  const steps = [repositoryStep({ github: github?.ok ? github.value : null, uninstalled, own, platform, repositories, tenants }), workerStep(work, platform)];
  const left = steps.filter(({ done }) => !done).length + 1;
  const undone = steps.findIndex(({ done }) => !done);
  // Somebody else brings the worker, and the pipeline need not wait for that.
  const next = undone === 1 && !steps[1]!.act ? -1 : undone;
  return (
    <>
      <Refresh on={["runs", "repositories", "workers", "shown"]} at={at} />
      <PageHead title={`${capital(inWords(left))} ${left === 1 ? "step" : "steps"} to the first run`} facts="This page follows by itself, and becomes the overview when the run arrives." />
      <ol aria-label="Steps" className="border-t">
        {steps.map((step, i) => (
          <Row key={step.title} step={step} number={i + 1} next={i === next} />
        ))}
        {next < 0 && came ? (
          <Row step={cameToNothing(came)} number={3} next />
        ) : next < 0 && repositories.length ? (
          <Soon fallback={<Row step={{ ...PUSH, says: "Reading the default branch…", act: null }} number={3} next />}>{() => Pipeline({ repositories, tenants })}</Soon>
        ) : (
          <Row step={{ ...PUSH, says: "The file .sentinel.yml in the repository says what to run. Sentinel offers one that fits, and its push starts the first run.", act: null }} number={3} next={false} />
        )}
      </ol>
    </>
  );
}

function cameToNothing({ id, repository, unstarted }: RepositorySummary): Step {
  const { reason, detail, next_attempt_ms } = unstarted!;
  const says = (
    <>
      {next_attempt_ms ? (
        <>
          The push to {nameOf(repository)} waits, and is tried again <At ms={next_attempt_ms} />.
        </>
      ) : (
        `The push to ${nameOf(repository)} started no run. ${outcomeOf({ state: "failed", reason })}.`
      )}{" "}
      {detail}
    </>
  );
  return { title: next_attempt_ms ? "Wait for the first run" : "Correct what stopped the push", done: false, says, act: { say: `Open ${repository.name}`, href: repositoryHref(id) } };
}

const PUSH = { title: "Push a pipeline", done: false };
const nameOf = ({ tenant, name }: { tenant: string; name: string }) => `${tenant}/${name}`;

function repositoryStep({ github, uninstalled, own, platform, repositories, tenants }: { /** Null when it could not be read. */ github: GithubApp | null; /** There is an App, and GitHub shows it nothing yet. */ uninstalled: boolean; own: string | null; platform: boolean; repositories: { tenant: string; name: string }[]; tenants: Tenant[] }): Step {
  const [first] = repositories;
  if (first) {
    const others = repositories.length - 1;
    return { title: "Add a repository", done: true, says: `${nameOf(first)}${others ? ` and ${others} more` : ""}`, act: own ? { say: "Add another", href: addRepositoriesHref(own) } : null };
  }
  const title = "Add a repository";
  if (!tenants.length) return platform ? { title: "Create an organization", done: false, says: "Repositories and their runs belong to one.", act: { say: "Create an organization", href: "/platform" } } : { title, done: false, says: "You are not in an organization yet. Somebody who administers one has to add you.", act: null };
  if (!own) return { title, done: false, says: `Somebody who administers ${tenants.map(({ slug }) => slug).join(" or ")} does this.`, act: null };
  const git = { say: "Use another Git server", href: addRepositoriesHref(own, "git") };
  if (github?.app && uninstalled) return { title: "Install the GitHub App and add a repository", done: false, says: `${github.app.name} exists. An owner on GitHub installs it and chooses the repositories that Sentinel may see.`, act: { say: "Install the App", href: addRepositoriesHref(own) }, or: git };
  if (github?.app) return { title, done: false, says: "From GitHub, or from any other Git server.", act: { say: "Add a repository", href: addRepositoriesHref(own) }, or: git };
  if (github?.can_create || platform) return { title: "Connect GitHub and add a repository", done: false, says: "Pushes and pull requests then start runs, and results appear on commits. Any other Git server works too.", act: { say: "Connect GitHub", href: organizationHref(own, "github") }, or: git };
  return { title, done: false, says: "From any Git server. GitHub is not connected yet, which is up to a platform administrator.", act: { say: "Add from a Git server", href: git.href } };
}

function workerStep(work: Work, platform: boolean): Step {
  const title = "Add a worker";
  if (work.workers?.some(({ ok }) => !ok)) return { title, done: false, says: "The workers could not be read.", act: { say: "See the workers", href: workersHref() } };
  const machines = machinesOf(work);
  const ready = machines.filter((machine) => standingOf(machine) === "ready");
  if (ready.length) return { title, done: true, says: `${ready[0]!.name}${ready.length > 1 ? ` and ${ready.length - 1} more` : ""} ${ready.length > 1 ? "are" : "is"} ready`, act: platform ? { say: "Add another", href: "/workers/add" } : null };
  const [broken] = machines;
  if (broken) {
    const is = { offline: "is offline", unfit: "cannot run jobs", "held-off": "is held off after it lost several jobs", removing: "is being removed", draining: "takes no new jobs", ready: "" }[standingOf(broken)];
    return { title: "Get a worker ready", done: false, says: `${broken.name} ${is}, and there is no other.`, act: { say: `See ${broken.name}`, href: workerHref(broken.id) }, or: platform ? { say: "Add another", href: "/workers/add" } : undefined };
  }
  return { title, done: false, says: platform ? "A Linux machine that does the jobs. It takes one command." : "A machine that does the jobs. Somebody who administers this Sentinel has to add one that your organization may use. Runs wait until then.", act: platform ? { say: "Add a worker", href: "/workers/add" } : null };
}

const RANK: PipelineState["state"][] = ["valid", "missing", "invalid", "empty"];

async function Pipeline({ repositories, tenants }: { repositories: { tenant: string; name: string }[]; tenants: Tenant[] }) {
  const mine = repositories.filter(({ tenant }) => tenants.some(({ slug, role }) => slug === tenant && role === "admin")).slice(0, LOOKED_AT);
  const looked = await Promise.all(mine.map(async (repository) => ({ repository, answer: await read<PipelineState>(`${repositoryPath(repository.tenant, repository.name)}/pipeline`) })));
  const [best] = looked.flatMap(({ repository, answer }) => (answer.ok ? [{ repository, of: answer.value }] : [])).sort((a, b) => RANK.indexOf(a.of.state) - RANK.indexOf(b.of.state));
  const row = (says: ReactNode, act: Place | null, title = PUSH.title) => <Row step={{ title, done: false, says, act }} number={3} next />;
  if (!best) {
    const [first] = repositories;
    const failed = looked.find(({ answer }) => !answer.ok);
    if (failed && !failed.answer.ok) return row(`The default branch of ${nameOf(failed.repository)} could not be read. ${failed.answer.error.message}`, { say: `Open ${failed.repository.name}`, href: namedRepositoryHref(failed.repository.tenant, failed.repository.name, "settings") });
    return row(<>Commit {FILE(".sentinel.yml")} to {nameOf(first!)}. That push starts the first run.</>, null);
  }
  const { repository, of } = best;
  const href = namedRepositoryHref(repository.tenant, repository.name, "settings");
  const name = nameOf(repository);
  switch (of.state) {
    case "valid":
      return row(<>{FILE(of.path)} is on {of.branch} of {name} and compiles. The next push starts the first run.</>, { say: "See what arrives", href }, "Push something");
    case "missing": {
      const [starter] = of.starters;
      return row(
        <>
          {name} has no {FILE(of.path)} yet.{starter ? <> “{starter.title}” fits what is in it{starter.because ? <>, because of {FILE(starter.because)}</> : null}.</> : null}
        </>,
        { say: "Choose its pipeline", href },
      );
    }
    case "invalid":
      return row(<>{FILE(of.path)} on {of.branch} of {name} does not compile, so nothing runs.</>, { say: "See what is wrong", href }, "Correct the pipeline");
    default:
      return row(`${name} has no commit yet. After the first one, its page offers a pipeline that fits.`, { say: `Open ${repository.name}`, href });
  }
}

const FILE = (name: string) => <code className="font-mono text-xs text-foreground">{name}</code>;

function Row({ step: { title, done, says, act, or }, number, next }: { step: Step; number: number; next: boolean }) {
  return (
    <li aria-current={next ? "step" : undefined} className="border-b">
      <div className="grid max-w-3xl grid-cols-[20px_minmax(0,1fr)] gap-x-3.5 px-(--gutter) py-4 sm:grid-cols-[20px_minmax(0,1fr)_auto]">
      {done ? (
        <StateGlyph state="passed" label="Done" size={18} className="mt-px" />
      ) : (
        <span aria-hidden="true" className={cn("grid size-5 place-items-center rounded-full border text-xs", next ? "border-foreground bg-foreground font-medium text-background" : "text-muted-foreground")}>
          {number}
        </span>
      )}
      <div className="min-w-0">
        <h2 className={cn("text-sm font-medium", !done && !next && "text-muted-foreground")}>{title}</h2>
        <p className="mt-0.5 max-w-[60ch] text-pretty break-words text-muted-foreground">{says}</p>
        {next && (act || or) ? (
          <div className="mt-3 flex flex-wrap gap-2">
            {act ? (
              <Link href={act.href} className={buttonVariants({ variant: "primary" })}>
                {act.say}
              </Link>
            ) : null}
            {or ? (
              <Link href={or.href} className={buttonVariants({ variant: "ghost" })}>
                {or.say}
              </Link>
            ) : null}
          </div>
        ) : null}
      </div>
      {!next && act ? (
        <Link href={act.href} className="text-xs text-muted-foreground underline decoration-line-strong hover:text-foreground max-sm:col-start-2 max-sm:mt-1.5 max-sm:justify-self-start sm:mt-0.5">
          {act.say}
        </Link>
      ) : null}
      </div>
    </li>
  );
}
