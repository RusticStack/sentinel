"use client";
import { usePathname } from "next/navigation";
import { SectionLinks } from "@/components/page/section-links";
import { type RepositoryTab, repositoryHref } from "@/lib/routes";

/** `admin`: may change its settings. Nobody else is offered them. */
export function RepositoryTabs({ id, name, admin }: { id: string; name: string; admin: boolean }) {
  const path = usePathname();
  const tabs: [string, RepositoryTab][] = [["Runs", ""], ["Insights", "insights"], ...(admin ? [["Settings", "settings"] as [string, RepositoryTab]] : [])];
  const sections = tabs.map(([label, tab]) => ({ label, href: repositoryHref(id, tab) }));
  return <SectionLinks label={`Pages of ${name}`} sections={sections} current={sections.find(({ href }) => href === path)?.href ?? repositoryHref(id)} />;
}
