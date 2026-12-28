import { durationsHref, flakyHref, organizationHref, searchLogsHref } from "@/lib/places";
import { feedHref } from "@/lib/routes";

/** Where else a repository is looked at. */
export function linksOf(slug: string, name: string, admin: boolean) {
  const repo = `${slug}/${name}`;
  return [
    { label: "Runs", href: feedHref({ repo }) },
    { label: "Durations", href: durationsHref({ repo }) },
    { label: "Flaky tests", href: flakyHref({ repo }) },
    { label: "Search its logs", href: searchLogsHref({ repo }) },
    ...(admin ? settingsOf(slug, name) : []),
  ];
}

/** What is set for it elsewhere, by administrators. */
export const settingsOf = (slug: string, name: string) => [
  { label: "Secrets", href: organizationHref(slug, "secrets", { repo: name }) },
  { label: "Storage limits", href: organizationHref(slug, "storage", { edit: name }) },
];
