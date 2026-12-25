import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ReasonKeeper } from "@/features/organization/reason";
import { type OrganizationSection, organizationHref } from "@/lib/places";
import { organization, standing } from "@/server/organizations";
import { Problem } from "@/ui/load";
import { Page } from "@/ui/page";
import { Sections } from "@/ui/sections";

type Slug = { params: Promise<{ slug: string }> };

export async function generateMetadata({ params }: Slug): Promise<Metadata> {
  const { slug } = await params;
  return { title: { default: slug, template: `%s · ${slug} | Sentinel` } };
}

/** `for`: who can do anything there. A section nobody may open is not offered; the controller refuses it anyway. */
const SECTIONS: { label: string; section: OrganizationSection; for: "all" | "operator" | "admin" }[] = [
  { label: "Overview", section: "", for: "all" },
  { label: "Repositories", section: "repositories", for: "all" },
  { label: "GitHub sync", section: "sync", for: "all" },
  { label: "Members", section: "members", for: "admin" },
  { label: "Invitations", section: "invitations", for: "admin" },
  { label: "Service accounts", section: "service-accounts", for: "admin" },
  { label: "Secrets", section: "secrets", for: "operator" },
  { label: "Storage", section: "storage", for: "admin" },
  { label: "GitHub runners", section: "runner", for: "all" },
  { label: "Activity", section: "activity", for: "admin" },
];

export default async function OrganizationLayout({ children, params }: LayoutProps<"/organizations/[slug]">) {
  const { slug } = await params;
  if (!/^[a-z0-9-]{1,63}$/.test(slug)) notFound();
  const [found, { admin, outside, role }] = await Promise.all([organization(slug), standing(slug)]);
  const trail = [{ label: "Organizations", href: "/organizations" as const }];
  if (!found.ok) {
    return (
      <Page title={slug} trail={trail}>
        <div className="mt-4">
          <Problem fault={found.error} what={`the organization ${slug}`} />
        </div>
      </Page>
    );
  }
  const offered = SECTIONS.filter((each) => admin || each.for === "all" || (each.for === "operator" && role === "operator"));
  return (
    <Page title={slug} trail={trail}>
      <Sections label={`Pages of ${slug}`} sections={offered.map(({ label, section }) => ({ label, href: organizationHref(slug, section) }))}>
        <ReasonKeeper key={slug} needed={outside}>
          {children}
        </ReasonKeeper>
      </Sections>
    </Page>
  );
}
