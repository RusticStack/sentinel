import { offeredSections } from "@/features/organization/page";
import { organizationHref } from "@/lib/places";
import { organization } from "@/server/organizations";
import { Problem } from "@/ui/load";
import { Page } from "@/ui/page";
import { Sections } from "@/ui/sections";

/* The frame of the sections that are not rebuilt yet. */
export default async function OldLayout({ children, params }: LayoutProps<"/organizations/[slug]">) {
  const { slug } = await params;
  const found = await organization(slug);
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
  return (
    <Page title={slug} trail={trail}>
      <Sections label={`Pages of ${slug}`} sections={(await offeredSections(slug)).map(({ label, section }) => ({ label, href: organizationHref(slug, section) }))}>
        {children}
      </Sections>
    </Page>
  );
}
