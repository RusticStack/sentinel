import { cache, type ReactNode } from "react";
import type { Invitations, Role } from "@/api/administration";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { SectionLinks } from "@/components/page/section-links";
import { TopBar } from "@/components/shell/top-bar";
import { Skeleton } from "@/components/ui/skeleton";
import { type OrganizationSection, organizationHref } from "@/lib/places";
import { read, session } from "@/server/controller";
import { organization, standing, tenantPath } from "@/server/organizations";
import { type Contents, Soon } from "@/server/soon";
import { Join } from "./join";

/** `for`: who can do anything there. A section nobody may open is not offered; the controller refuses it anyway. */
const SECTIONS: { label: string; section: OrganizationSection; for: "all" | "operator" | "admin" }[] = [
  { label: "Overview", section: "", for: "all" },
  { label: "Repositories", section: "repositories", for: "all" },
  { label: "GitHub", section: "github", for: "admin" },
  { label: "Members", section: "members", for: "admin" },
  { label: "Invitations", section: "invitations", for: "admin" },
  { label: "Service accounts", section: "service-accounts", for: "admin" },
  { label: "Secrets", section: "secrets", for: "operator" },
  { label: "Storage", section: "storage", for: "admin" },
  { label: "Runner", section: "runner", for: "all" },
  { label: "Activity", section: "activity", for: "admin" },
];

/** Why nobody is invited by email here, or null where people are. */
export async function uninvited(slug: string): Promise<"personal" | "github" | null> {
  const found = await organization(slug);
  if (!found.ok || found.value.kind === "personal") return "personal";
  return found.value.membership === "github" ? "github" : null;
}

export const invitationsOf = cache((slug: string) => read<Invitations>(`${tenantPath(slug)}/invitations`));

async function pendingInvitations(slug: string): Promise<number> {
  const [{ admin }, off] = await Promise.all([standing(slug), uninvited(slug)]);
  if (!admin || off) return 0;
  const found = await invitationsOf(slug);
  return found.ok ? found.value.invitations.filter(({ state }) => state === "pending").length : 0;
}

/** The pages of an organization, and whether somebody with that role gets each. */
export const sectionsFor = (role: Role | null, admin = role === "admin") => SECTIONS.map(({ label, section, for: whom }) => ({ label, section, gets: admin || whom === "all" || (whom === "operator" && role === "operator") }));

export async function offeredSections(slug: string) {
  const { admin, role } = await standing(slug);
  return sectionsFor(role, admin).filter(({ gets }) => gets);
}

/** The reader's own ID when they administer the platform and are no member of an organization whose members are kept here. */
async function mayJoin(slug: string): Promise<string | null> {
  const [{ platform, role }, off, current] = await Promise.all([standing(slug), uninvited(slug), session()]);
  return platform && !role && !off && current.ok ? current.value.me.user : null;
}

interface OrganizationPageProps {
  slug: string;
  section: OrganizationSection;
  title: string;
  /** Read while the rest of the page is already there. */
  facts?: ReactNode | Contents;
  actions?: ReactNode;
  /** Stands in the place of `children` until they are read. */
  skeleton: ReactNode;
  children: Contents;
}

/** The frame of an organization's section: where it is, the other sections, and its heading. */
export async function OrganizationPage({ slug, section, title, facts, actions, skeleton, children }: OrganizationPageProps) {
  const [found, offered, pending, joins] = await Promise.all([organization(slug), offeredSections(slug), pendingInvitations(slug), mayJoin(slug)]);
  return (
    <>
      <TopBar trail={[{ label: "Organizations", href: "/organizations" }]} page={slug}>
        {joins ? <Join slug={slug} me={joins} /> : null}
        {found.ok ? actions : null}
      </TopBar>
      {found.ok ? (
        <>
          <SectionLinks label={`Pages of ${slug}`} current={organizationHref(slug, section)} sections={offered.map((each) => ({ label: each.label, href: organizationHref(slug, each.section), count: each.section === "invitations" ? pending : undefined }))} />
          <PageHead title={title} facts={typeof facts === "function" ? <Soon fallback={<Skeleton className="mt-1.5 h-3 w-56" />}>{facts}</Soon> : facts} />
          <Soon fallback={skeleton}>{children}</Soon>
        </>
      ) : (
        <>
          <PageHead title={slug} />
          <Problem fault={found.error} what={`the organization ${slug}`} />
        </>
      )}
    </>
  );
}
