import type { Metadata } from "next";
import type { ReactNode } from "react";
import type { Organization, OrganizationAudit, RunnerMode, Secrets, Storage } from "@/api/administration";
import type { Loaded } from "@/api/loaded";
import type { RepositoriesBrief } from "@/api/types";
import { WithRail } from "@/components/page/layouts";
import { Fact, Facts, Section } from "@/components/page/section";
import { Ago } from "@/components/time/elapsed";
import { TriangleAlertIcon, ChevronRightIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { memberNames } from "@/features/organization/names";
import { invitationsOf, OrganizationPage, offeredSections, uninvited } from "@/features/organization/page";
import { bytes, count, words } from "@/lib/format";
import { type OrganizationSection, organizationHref } from "@/lib/places";
import { read } from "@/server/controller";
import { reported, syncOf } from "@/server/exchange";
import { membersOf, organization, standing, tenantPath } from "@/server/organizations";
import { type Contents, Soon } from "@/server/soon";

export async function generateMetadata({ params }: PageProps<"/organizations/[slug]">): Promise<Metadata> {
  return { title: (await params).slug };
}

export default async function OverviewPage({ params }: PageProps<"/organizations/[slug]">) {
  const { slug } = await params;
  const [found, { admin }] = await Promise.all([organization(slug), standing(slug)]);
  const it = found.ok ? found.value : null;
  return (
    <OrganizationPage slug={slug} section="" title={slug} facts={it ? <Standing it={it} /> : null} skeleton={null}>
      {async () =>
        it ? (
          <WithRail
            rail={
              <>
                <Section title="Who belongs here">
                  <Membership it={it} />
                </Section>
                <Section title="About">
                  <Facts>
                    <Fact label="GitHub App">{it.github_installation ? "Installed" : "Not installed"}</Fact>
                    <Fact label="Created">
                      <Ago ms={it.created_ms} />
                    </Fact>
                  </Facts>
                </Section>
              </>
            }
          >
            {it.github_sync?.unanswered ? <Unanswered {...it.github_sync} /> : null}
            {admin ? (
              <Soon fallback={null}>{() => StorageNotice({ slug })}</Soon>
            ) : null}
            <Places slug={slug} />
          </WithRail>
        ) : null
      }
    </OrganizationPage>
  );
}

const Standing = ({ it }: { it: Organization }) =>
  it.kind === "personal" ? "Your own space. To work with others, ask a platform administrator for an organization." : it.role ? `You are ${{ admin: "an administrator", operator: "an operator", reader: "a reader" }[it.role]} here.` : "You see it as a platform administrator, and are not a member.";

async function Places({ slug }: { slug: string }) {
  const [offered, off] = await Promise.all([offeredSections(slug), uninvited(slug)]);
  return (
    <ul aria-label={`What is in ${slug}`}>
      {offered.map(({ section, label }) => {
        const Say = PLACES[section];
        if (!Say || (section === "invitations" && off)) return null;
        return (
          <li key={section} className="border-b">
            <Link href={organizationHref(slug, section)} className="group grid min-h-12 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-6 px-(--gutter) py-2 transition-colors -outline-offset-2! hover:bg-muted md:grid-cols-[10rem_minmax(0,1fr)_auto]">
              <span className="font-medium">{label}</span>
              <span className="text-muted-foreground max-md:col-start-1 max-md:row-start-2 max-md:text-xs">
                <Soon fallback={<Skeleton className="h-3 w-40" />}>{() => Say({ slug })}</Soon>
              </span>
              <ChevronRightIcon className="size-4 text-faint transition-colors group-hover:text-foreground max-md:row-span-2 max-md:row-start-1 max-md:col-start-2" />
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

const Warn = ({ children }: { children: ReactNode }) => <span className="text-warn">{children}</span>;
const said = <T,>(of: Loaded<T>, say: (value: T) => Awaited<ReactNode>) => (of.ok ? say(of.value) : of.error.status === 403 ? "You may not see this." : "Could not be read.");

async function Repositories({ slug }: { slug: string }) {
  const [summary, sync] = await Promise.all([read<RepositoriesBrief>(`/api/v1/repositories/summary?brief=true&limit=1&order=standing&tenant=${encodeURIComponent(slug)}`), syncOf(slug)]);
  const late = sync ? [...sync.of.values()].filter((each) => reported(each, sync.now).late).length : 0;
  return said(summary, ({ total, standing }) => {
    const failing = standing?.failing ?? 0;
    return total ? (
      <>
        {total.toLocaleString("en")}
        {failing ? <>, <span className="text-fail">{failing} failing on the default branch</span></> : null}
        {late ? <>, <Warn>{late} behind on GitHub</Warn></> : null}
      </>
    ) : (
      "None yet"
    );
  });
}

async function People({ slug }: { slug: string }) {
  return said(await membersOf(slug), ({ members, complete }) => {
    const people = members.filter(({ kind, active }) => kind === "person" && active);
    const admins = people.filter(({ role }) => role === "admin").length;
    const open = people.filter(({ second_factor }) => second_factor === false).length;
    return (
      <>
        {complete ? "" : "More than "}
        {count(people.length, "person", "people")}, {count(admins, "administrator")}
        {open ? `, ${open} without a second factor` : ""}
      </>
    );
  });
}

const Waiting = async ({ slug }: { slug: string }) =>
  said(await invitationsOf(slug), ({ invitations }) => {
    const waiting = invitations.filter(({ state }) => state === "pending").length;
    return waiting ? `${waiting} not answered yet` : "None waits for an answer";
  });

/** Named rather than counted, while there are few. */
const FEW = 3;

const Services = async ({ slug }: { slug: string }) =>
  said(await membersOf(slug), ({ members }) => {
    const names = members.filter(({ kind }) => kind === "service").map(({ display_name }) => display_name);
    return names.length ? <span className="block truncate">{names.length > FEW ? `${names.slice(0, FEW - 1).join(", ")} and ${names.length - FEW + 1} more` : names.join(", ")}</span> : "None yet";
  });

const SecretCount = async ({ slug }: { slug: string }) =>
  said(await read<Secrets>(`${tenantPath(slug)}/secrets?limit=100`), ({ secrets, next }) => {
    const live = secrets.filter(({ active }) => active).length;
    return live ? `${live}${next ? " or more" : ""} for the whole organization, beside those of each repository` : "None for the whole organization";
  });

async function Stored({ slug }: { slug: string }) {
  return said(await read<Storage>(`${tenantPath(slug)}/storage`), ({ classes, thresholds, effective }) => {
    const used = classes.counted.reduce((sum, each) => sum + classes[each], 0);
    const quota = effective.tenant_quota_bytes;
    return (
      <span className="flex items-center gap-4">
        <span>
          {bytes(used)}
          {quota ? ` of ${bytes(quota)}` : ", no limit"}
        </span>
        {quota ? (
          <span aria-hidden className="h-1.5 w-32 bg-well outline outline-border max-md:hidden">
            <span className={`block h-full ${{ ok: "bg-trace", soft: "bg-warn", hard: "bg-fail" }[thresholds.state]}`} style={{ width: `${Math.min(100, (100 * used) / quota)}%` }} />
          </span>
        ) : null}
      </span>
    );
  });
}

const Runner = async ({ slug }: { slug: string }) =>
  said(await read<RunnerMode>(`${tenantPath(slug)}/runner-mode`), ({ enabled, missing }) =>
    enabled ? missing.length ? <Warn>On, but the GitHub App lacks a permission</Warn> : "On: jobs of GitHub Actions run on your workers" : "Off. It runs jobs of GitHub Actions on your workers",
  );

const DID: Record<string, string> = { cancel_run: "canceled a run", cancel_job: "canceled a job", rerun_job: "ran a job again", approve_job: "approved a job", refuse_job: "refused a job" };

async function LastEvent({ slug }: { slug: string }) {
  const [audit, members] = await Promise.all([read<OrganizationAudit>(`${tenantPath(slug)}/audit?limit=1`), membersOf(slug)]);
  return said(audit, ({ events: [last] }) =>
    last ? (
      <>
        {(last.actor && memberNames(members.ok ? members.value.members : []).get(last.actor)) ?? (last.actor ? "Somebody" : "The operator")} {DID[last.action] ?? words(last.action)}, <Ago ms={last.at_ms} />
      </>
    ) : (
      "Nobody has stopped or repeated a run yet"
    ),
  );
}

function Membership({ it }: { it: Organization }) {
  const domains = it.auto_join?.domains ?? [];
  return (
    <div className="flex flex-col gap-2 px-(--gutter) pb-4 text-muted-foreground">
      <p>
        {it.kind === "personal"
          ? "Only you."
          : it.membership === "github"
            ? "The members of the organization on GitHub. Its owners are administrators here, everybody else is an operator, and what each may do in a repository follows their permission there."
            : it.github_installation
              ? "The people its administrators add. Invitations by email are off, because the GitHub App is installed."
              : "The people its administrators add or invite by email."}
      </p>
      {domains.length ? (
        <p>
          {it.auto_join?.applies ? "Whoever confirms an address at " : "No effect here, though set for the deployment: "}
          <span className="font-medium text-foreground">{domains.join(", ")}</span>
          {it.auto_join?.applies ? " joins as a reader." : "."}
        </p>
      ) : null}
      {it.github_sync && !it.github_sync.unanswered ? (
        <p>
          <Confirmed ms={it.github_sync.confirmed_ms} />
          {it.github_sync.check_due ? " Another check is about to run." : ""}
        </p>
      ) : null}
    </div>
  );
}

const Confirmed = ({ ms }: { ms: number | null }) =>
  ms ? (
    <>
      GitHub last confirmed your membership <Ago ms={ms} />.
    </>
  ) : (
    "GitHub has not confirmed your membership yet."
  );

const Band = ({ title, children }: { title: string; children: ReactNode }) => (
  <div className="flex items-start gap-2.5 border-b bg-warn-tint px-(--gutter) py-3">
    <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
    <div className="max-w-[72ch]">
      <p className="font-medium">{title}</p>
      <p className="text-muted-foreground">{children}</p>
    </div>
  </div>
);

const Unanswered = ({ confirmed_ms, unanswered }: NonNullable<Organization["github_sync"]>) => (
  <Band title="GitHub does not answer about your membership">
    The last {count(unanswered, "check")} got no answer. <Confirmed ms={confirmed_ms} /> You keep the access you have for a limited time, and get nothing new until GitHub answers. Sentinel keeps trying.
  </Band>
);

/** An administrator should not have to look for a warning that still stands. */
async function StorageNotice({ slug }: { slug: string }) {
  const storage = await read<Storage>(`${tenantPath(slug)}/storage`);
  // The section's own line says that it could not be read.
  if (!storage.ok) return null;
  const { notice, thresholds } = storage.value;
  if (!notice && thresholds.state === "ok") return null;
  return (
    <Band title={thresholds.state === "hard" ? "Storage is full: new artifacts are refused" : thresholds.state === "soft" ? "Storage is running out" : "Storage was running out"}>
      {notice ? (
        <>
          {bytes(notice.used_bytes)} of {bytes(notice.limit_bytes)} were used when {notice.delivery === "mail" ? "the administrators were told by email" : "this was noticed"}, <Ago ms={notice.notified_ms} />.{" "}
        </>
      ) : null}
      <Link href={organizationHref(slug, "storage")} className="text-foreground underline decoration-line-strong hover:decoration-current">
        See what is stored
      </Link>
    </Band>
  );
}

/** What each section holds, so that the way there starts with knowing whether it is worth going. */
const PLACES: Partial<Record<OrganizationSection, (at: { slug: string }) => ReturnType<Contents>>> = {
  repositories: Repositories,
  members: People,
  invitations: Waiting,
  "service-accounts": Services,
  secrets: SecretCount,
  storage: Stored,
  runner: Runner,
  activity: LastEvent,
};
