import { failuresHref, organizationHref, searchLogsHref } from "@/lib/places";
import { repositoryHref } from "@/lib/routes";

/** Where else a repository is looked at. */
export function linksOf(id: string, slug: string, name: string, admin: boolean) {
  const repo = `${slug}/${name}`;
  return [
    { label: "Runs", href: repositoryHref(id) },
    { label: "Insights", href: repositoryHref(id, "insights") },
    ...(admin ? [{ label: "Settings", href: repositoryHref(id, "settings") }] : []),
    { label: "Failures", href: failuresHref({ repo }) },
    { label: "Search its logs", href: searchLogsHref({ repo }) },
    ...(admin ? settingsOf(slug, name) : []),
  ];
}

/** What is set for it elsewhere, by administrators. */
export const settingsOf = (slug: string, name: string) => [
  { label: "Secrets", href: organizationHref(slug, "secrets", { repo: name }) },
  { label: "Storage limits", href: organizationHref(slug, "storage", { edit: name }) },
];
