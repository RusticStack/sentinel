import { type ReactNode, Suspense } from "react";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { SectionLinks } from "@/components/page/section-links";
import { TopBar } from "@/components/shell/top-bar";
import { Skeleton } from "@/components/ui/skeleton";
import { type OrganizationSection, organizationHref } from "@/lib/places";
import { organization, standing } from "@/server/organizations";

/** `for`: who can do anything there. A section nobody may open is not offered; the controller refuses it anyway. */
const SECTIONS: { label: string; section: OrganizationSection; for: "all" | "operator" | "admin" }[] = [
  { label: "Overview", section: "", for: "all" },
  { label: "Repositories", section: "repositories", for: "all" },
  { label: "Sync", section: "sync", for: "all" },
  { label: "Members", section: "members", for: "admin" },
  { label: "Invitations", section: "invitations", for: "admin" },
  { label: "Service accounts", section: "service-accounts", for: "admin" },
  { label: "Secrets", section: "secrets", for: "operator" },
  { label: "Storage", section: "storage", for: "admin" },
  { label: "Runner", section: "runner", for: "all" },
  { label: "Activity", section: "activity", for: "admin" },
];

export async function offeredSections(slug: string) {
  const { admin, role } = await standing(slug);
  return SECTIONS.filter((each) => admin || each.for === "all" || (each.for === "operator" && role === "operator"));
}

interface OrganizationPageProps {
  slug: string;
  section: OrganizationSection;
  title: string;
  /** Read while the rest of the page is already there. */
  facts?: ReactNode;
  actions?: ReactNode;
  /** Stands in the place of `children` until they are read. */
  skeleton: ReactNode;
  children: ReactNode;
}

/** The frame of an organization's section: where it is, the other sections, and its heading. */
export async function OrganizationPage({ slug, section, title, facts, actions, skeleton, children }: OrganizationPageProps) {
  const [found, offered] = await Promise.all([organization(slug), offeredSections(slug)]);
  return (
    <>
      <TopBar trail={[{ label: "Organizations", href: "/organizations" }]} page={slug}>
        {found.ok ? actions : null}
      </TopBar>
      {found.ok ? (
        <>
          <SectionLinks label={`Pages of ${slug}`} current={organizationHref(slug, section)} sections={offered.map((each) => ({ label: each.label, href: organizationHref(slug, each.section) }))} />
          <PageHead title={title} facts={facts ? <Suspense fallback={<Skeleton className="mt-1.5 h-3 w-56" />}>{facts}</Suspense> : null} />
          <Suspense fallback={skeleton}>{children}</Suspense>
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
