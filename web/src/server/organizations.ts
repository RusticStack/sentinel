import "server-only";
import { notFound } from "next/navigation";
import { cache } from "react";
import type { Member, Members, Organization } from "@/api/administration";
import { type Fault, type Loaded, loaded } from "@/api/loaded";
import type { Repositories, Repository, Tenant } from "@/api/types";
import { read, required, session } from "./controller";

export const tenantPath = (slug: string) => `/api/v1/tenants/${encodeURIComponent(slug)}`;
export const repositoryPath = (slug: string, name: string) => `${tenantPath(slug)}/repos/${encodeURIComponent(name)}`;

/** Pages of 100 read for one list; an organization with more is said to be incomplete. */
const MAX_PAGES = 20;

export interface RepositoryList {
  repositories: Repository[];
  /** Why the list ends early, when it does. */
  fault: Fault | null;
  complete: boolean;
}

/** By name. Read once per page render, however many parts ask. */
export const repositoriesOf = cache(async (slug: string): Promise<RepositoryList> => {
  const repositories: Repository[] = [];
  let after: string | null = null;
  let fault: Fault | null = null;
  let complete = false;
  for (let i = 0; i < MAX_PAGES && !fault && !complete; i++) {
    const page: Loaded<Repositories> = await read(`${tenantPath(slug)}/repos${after ? `?after=${after}` : ""}`);
    if (!page.ok) fault = page.error;
    else {
      repositories.push(...page.value.repos);
      after = page.value.next;
      complete = !after;
    }
  }
  repositories.sort((a, b) => (a.name < b.name ? -1 : 1));
  return { repositories, fault, complete };
});

/** The organization a page is about; the frame around the page and the page itself share one read. */
export const organization = cache(async (slug: string): Promise<Loaded<Organization>> => required(await read<Organization>(`${tenantPath(slug)}/settings`)));

/** What the reader may do there. It only decides what is drawn: the controller judges every read and change itself. */
export async function standing(slug: string): Promise<{ admin: boolean; /** A platform administrator who is not one of its own. */ outside: boolean; role: Tenant["role"] | null; platform: boolean }> {
  const [found, current] = await Promise.all([organization(slug), session()]);
  const platform = current.ok && current.value.me.super_admin;
  const role = found.ok ? found.value.role : null;
  return { admin: role === "admin" || platform, outside: platform && role !== "admin", role, platform };
}

/** Pages of 100 members read for one list. */
const MAX_MEMBER_PAGES = 10;

/** Every member, as far as a page can hold them. */
export const membersOf = cache(async (slug: string): Promise<Loaded<{ members: Member[]; complete: boolean }>> => {
  const members: Member[] = [];
  let after: string | null = null;
  for (let i = 0; i < MAX_MEMBER_PAGES; i++) {
    const page: Loaded<Members> = await read(`${tenantPath(slug)}/members?limit=100${after ? `&after=${after}` : ""}`);
    // Part of a list of people would pass for all of it.
    if (!page.ok) return page;
    members.push(...page.value.members);
    after = page.value.next;
    if (!after) return loaded({ members, complete: true });
  }
  return loaded({ members, complete: false });
});

/** Pages of the platform do not exist for anybody else. */
export async function platformOnly() {
  const current = await session();
  if (current.ok && !current.value.me.super_admin) notFound();
}
