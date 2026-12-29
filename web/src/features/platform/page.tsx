import { cache, type ReactNode } from "react";
import type { Applications } from "@/api/administration";
import { PageHead } from "@/components/page/page-head";
import { SectionLinks } from "@/components/page/section-links";
import { TopBar } from "@/components/shell/top-bar";
import { Skeleton } from "@/components/ui/skeleton";
import { type PlatformSection, platformHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { type Contents, mind, Soon } from "@/server/soon";

const SECTIONS: { label: string; section: PlatformSection }[] = [
  { label: "Organizations", section: "" },
  { label: "Applications", section: "applications" },
  { label: "Registration", section: "registration" },
  { label: "Pools", section: "pools" },
  { label: "Storage and backups", section: "storage" },
  { label: "Git servers and runners", section: "servers" },
  { label: "Audit", section: "audit" },
];

/** The most applications shown at once. The next follow as they are decided. */
export const APPLICATIONS = 100;
export const applicationsOf = cache(async () => required(await read<Applications>(`/api/v1/admin/registrations?limit=${APPLICATIONS}`)));

interface PlatformPageProps {
  section: PlatformSection;
  title: string;
  facts?: Awaited<ReactNode> | Contents;
  actions?: ReactNode;
  /** Stands in the place of `children` if reading them takes long. */
  skeleton: ReactNode;
  children: Contents;
}

/** The frame of the platform's sections, which only its administrators reach. */
export async function PlatformPage({ section, title, facts, actions, skeleton, children }: PlatformPageProps) {
  mind(children, facts);
  const applications = await applicationsOf();
  const waiting = applications.ok ? applications.value.pending.length : 0;
  return (
    <>
      <TopBar page="Platform">{actions}</TopBar>
      <SectionLinks label="Pages of the platform" current={platformHref(section)} sections={SECTIONS.map((each) => ({ label: each.label, href: platformHref(each.section), count: each.section === "applications" ? waiting : undefined }))} />
      <PageHead title={title} facts={facts instanceof Promise ? <Soon fallback={<Skeleton className="mt-1.5 h-3 w-56" />}>{facts}</Soon> : facts} />
      <Soon fallback={skeleton}>{children}</Soon>
    </>
  );
}
