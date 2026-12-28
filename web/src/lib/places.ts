/** The addresses of the pages about work, machines, history, organizations and the platform. */
import type { Route } from "next";

const address = (path: string, query: Record<string, string | null | undefined> = {}) => {
  const search = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) if (value) search.set(name, value);
  return (search.size ? `${path}?${search}` : path) as Route;
};

export const workersHref = (org?: string) => address("/workers", { org });
export const workerHref = (id: string) => address(`/workers/${id}`);

type Query = Record<string, string | null | undefined>;
/** `run`: the one that the panel shows. */
export const queueHref = (query: { run?: string } = {}) => address("/queue", query);
export const durationsHref = (query: Query = {}) => address("/history", query);
export const failuresHref = (query: Query = {}) => address("/history/failures", query);
export const waitsHref = (query: Query = {}) => address("/history/waits", query);
export const flakyHref = (query: Query = {}) => address("/history/flaky", query);
export const searchLogsHref = (query: Query = {}) => address("/history/search", query);
export const compareHref = (query: Query) => address("/history/compare", query);

export type OrganizationSection =
  | ""
  | "members"
  | "invitations"
  | "repositories"
  | "github"
  | "secrets"
  | "service-accounts"
  | "storage"
  | "runner"
  | "activity";
export const organizationHref = (slug: string, section: OrganizationSection = "", query?: Query) =>
  address(`/organizations/${slug}${section && `/${section}`}`, query);
export const repositoryHref = (slug: string, name: string) => address(`/organizations/${slug}/repositories/${encodeURIComponent(name)}`);
/** Where its page says what GitHub did not take. */
export const refusedHref = (slug: string, name: string) => `${repositoryHref(slug, name)}#refused` as Route;

/** Not under the repositories, where one may be called "add". `from`: another Git server than GitHub. */
export const addRepositoriesHref = (slug: string, from?: "git") => address(`/organizations/${slug}/add-repositories${from ? `/${from}` : ""}`);

export const serviceAccountHref = (slug: string, user: string) => address(`/organizations/${slug}/service-accounts/${user}`);

export type PlatformSection = "" | "applications" | "registration" | "pools" | "storage" | "servers" | "audit";
export const platformHref = (section: PlatformSection = "", query?: Query) => address(`/platform${section && `/${section}`}`, query);
