import type { Metadata } from "next";
import { type PlatformSection, platformHref } from "@/lib/places";
import { platformOnly } from "@/server/organizations";
import { Page } from "@/ui/page";
import { Sections } from "@/ui/sections";

export const metadata: Metadata = { title: { default: "Platform", template: "%s · Platform | Sentinel" } };

const SECTIONS: { label: string; section: PlatformSection }[] = [
  { label: "Organizations", section: "" },
  { label: "Applications", section: "applications" },
  { label: "Registration", section: "registration" },
  { label: "Pools", section: "pools" },
  { label: "Storage and backups", section: "storage" },
  { label: "Audit", section: "audit" },
];

export default async function PlatformLayout({ children }: LayoutProps<"/platform">) {
  await platformOnly();
  return (
    <Page title="Platform">
      <Sections label="Pages of the platform" sections={SECTIONS.map(({ label, section }) => ({ label, href: platformHref(section) }))}>
        {children}
      </Sections>
    </Page>
  );
}
